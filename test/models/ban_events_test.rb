require "test_helper"

class BanEventsTest < ActiveSupport::TestCase
  def setup
    Beskar::BannedIp.destroy_all
    @events = []
    @subscriber = Beskar::BanEvents.subscribe { |event| @events << [event.name, event.payload] }
  end

  def teardown
    ActiveSupport::Notifications.unsubscribe(@subscriber)
    Beskar::BannedIp.destroy_all
  end

  def admin
    Beskar::Services::AdministrativeBans.new(actor: "admin:test", reason: "Ban events", request_id: "request-events")
  end

  def names
    @events.map(&:first)
  end

  test "ban! on a new address publishes a created snapshot" do
    ban = Beskar::BannedIp.ban!("203.0.113.10", reason: "waf_violation", duration: 1.hour, details: "secret", metadata: {"k" => "v"})

    assert_equal [Beskar::BanEvents::CREATED], names
    payload = @events.first.last
    assert_equal({ban_id: ban.id, ip_address: "203.0.113.10", reason: "waf_violation", permanent: false,
                  banned_at: ban.banned_at, expires_at: ban.expires_at, violation_count: 1, active: true}, payload)
    assert payload.frozen?
    assert_not payload.key?(:details)
    assert_not payload.key?(:metadata)
  end

  test "escalating an existing ban publishes an update with the new state" do
    Beskar::BannedIp.ban!("203.0.113.11", reason: "waf_violation")
    @events.clear

    ban = Beskar::BannedIp.ban!("203.0.113.11", reason: "waf_violation")

    assert_equal [Beskar::BanEvents::UPDATED], names
    assert_equal 2, @events.first.last[:violation_count]
    assert_equal ban.expires_at, @events.first.last[:expires_at]
  end

  test "extend_ban! publishes an update" do
    ban = Beskar::BannedIp.ban!("203.0.113.12", reason: "manual", duration: 1.hour)
    @events.clear

    ban.extend_ban!(2.hours)

    assert_equal [Beskar::BanEvents::UPDATED], names
  end

  test "administrative changes publish one update per changed ban" do
    first = Beskar::BannedIp.ban!("203.0.113.13", reason: "manual", duration: 1.hour)
    second = Beskar::BannedIp.ban!("203.0.113.14", reason: "manual", duration: 1.hour)
    @events.clear

    admin.change!([first.id, second.id], action: "make_permanent")
    assert_equal [Beskar::BanEvents::UPDATED] * 2, names
    assert @events.all? { |_, payload| payload[:permanent] && payload[:active] }

    @events.clear
    admin.change!([first.id], action: "update", attributes: {reason: "reviewed"})
    assert_equal [Beskar::BanEvents::UPDATED], names
    assert_equal "reviewed", @events.first.last[:reason]
  end

  test "administrative extend and create publish events" do
    ban = admin.create!(Beskar::BannedIp.new(ip_address: "203.0.113.15", reason: "manual",
      banned_at: Time.current, expires_at: 1.hour.from_now))
    assert_equal [Beskar::BanEvents::CREATED], names

    @events.clear
    admin.change!([ban.id], action: "extend", duration: "6h")
    assert_equal [Beskar::BanEvents::UPDATED], names
  end

  test "an update without real changes publishes nothing" do
    ban = Beskar::BannedIp.ban!("203.0.113.16", reason: "manual", duration: 1.hour)
    @events.clear

    ban.save!
    admin.change!([ban.id], action: "update", attributes: {reason: "manual"})

    assert_empty @events
  end

  test "every removal path publishes a removed event" do
    Beskar::BannedIp.ban!("203.0.113.17", reason: "manual")
    instance = Beskar::BannedIp.ban!("203.0.113.18", reason: "manual")
    administered = Beskar::BannedIp.ban!("203.0.113.19", reason: "manual")
    Beskar::BannedIp.create!(ip_address: "203.0.113.20", reason: "old", banned_at: 2.hours.ago, expires_at: 1.hour.ago)
    @events.clear

    assert Beskar::BannedIp.unban!("203.0.113.17")
    instance.unban!
    admin.change!([administered.id], action: "unban")
    Beskar::BannedIp.cleanup_expired!

    assert_equal [Beskar::BanEvents::REMOVED] * 4, names
    assert_equal %w[203.0.113.17 203.0.113.18 203.0.113.19 203.0.113.20], @events.map { |_, payload| payload[:ip_address] }
    assert @events.none? { |_, payload| payload[:active] }
  end

  test "a rolled-back transaction publishes nothing" do
    Beskar::BannedIp.transaction do
      Beskar::BannedIp.ban!("203.0.113.21", reason: "manual")
      raise ActiveRecord::Rollback
    end

    assert_empty @events
    assert_not Beskar::BannedIp.exists?(ip_address: "203.0.113.21")
  end

  test "events are published only after the enclosing transaction commits" do
    published_inside = nil
    Beskar::BannedIp.transaction do
      Beskar::BannedIp.ban!("203.0.113.22", reason: "manual")
      published_inside = @events.dup
    end

    assert_empty published_inside
    assert_equal [Beskar::BanEvents::CREATED], names
  end

  test "a failing subscriber does not break the ban and is logged" do
    failing = Beskar::BanEvents.subscribe(:created) { raise "subscriber down" }
    Beskar::Logger.expects(:warn).with("Ban event subscriber failed (RuntimeError)", component: :BanEvents)

    ban = Beskar::BannedIp.ban!("203.0.113.23", reason: "manual")

    assert ban.persisted?
    assert Beskar::BannedIp.banned?("203.0.113.23")
    assert_equal [Beskar::BanEvents::CREATED], names
  ensure
    ActiveSupport::Notifications.unsubscribe(failing)
  end

  test "subscribe filters by kind and rejects unknown kinds" do
    removed = []
    subscriber = Beskar::BanEvents.subscribe(:removed) { |event| removed << event.name }

    Beskar::BannedIp.ban!("203.0.113.24", reason: "manual")
    Beskar::BannedIp.unban!("203.0.113.24")

    assert_equal [Beskar::BanEvents::REMOVED], removed
    assert_raises(ArgumentError) { Beskar::BanEvents.subscribe(:expired) {} }
    assert_raises(ArgumentError) { Beskar::BanEvents.subscribe(:all) }
  ensure
    ActiveSupport::Notifications.unsubscribe(subscriber)
  end
end
