require "test_helper"

# The admission hook must count the account whose password the action verifies.
# Reported by kta1kri (https://github.com/kta1kri).
class LoginIdentityConflictTest < ActionDispatch::IntegrationTest
  # The controller documented up to 0.2.1, still present in applications.
  class ImplicitIdentityController < ApplicationController
    include Authentication
    include Beskar::Controllers::SecurityTracking

    allow_unauthenticated_access only: :create
    before_action -> { admit_authentication_attempt(User, :user) }, only: :create

    def create
      identity = params[:nested_form] ? params.require(:user) : params
      if (user = User.authenticate_by(identity.permit(:email_address, :password)))
        return unless complete_authentication(user) { start_new_session_for(user) }
        head :created
      else
        track_authentication_failure(User, :user)
        head :unauthorized
      end
    end
  end

  setup do
    @victim = create(:user, email_address: "victim@example.com", password: "password123")
    @limiter = Beskar::Services::RateLimiter
    Beskar.configuration.monitor_only = false
    Beskar.configuration.ip_whitelist = []
    Beskar.configuration.rate_limiting[:account_attempts][:limit] = 2
    Beskar.configuration.risk_based_locking.merge!(enabled: false, notify_user: false)
  end

  teardown do
    Beskar.configuration.monitor_only = false
    Beskar.configuration.ip_whitelist = []
  end

  test "documented integration counts the verified account despite decoy fields" do
    2.times do |i|
      login("/session", i, password: "wrong", user: {email_address: "decoy#{i}@example.com"})
      assert_response :redirect
    end
    login("/session", 3, user: {email_address: "decoy3@example.com"})

    assert_response :too_many_requests
    assert_empty @victim.sessions
    assert_equal 2, @victim.security_events.login_failures.count
    assert_equal 1, @victim.security_events.where(event_type: "authentication_blocked").count
  end

  test "audit records the admitted identity instead of a decoy" do
    event = build(:security_event, user: nil)
    Beskar::SecurityEvent.expects(:new).with(has_entry(:attempted_email, "victim@example.com")).returns(event)

    login("/session", 1, password: "wrong", user: {email_address: "decoy@example.com"})

    assert_response :redirect
  end

  test "scalar scope parameter does not suppress the failure audit" do
    login("/session", 1, password: "wrong", user: "scalar")

    assert_response :redirect
    assert_equal 1, @victim.security_events.login_failures.count
  end

  test "implicit identity denies contradictory fields before verifying the password" do
    User.expects(:authenticate_by).never

    implicit_login(1, user: {email_address: "decoy@example.com"})

    assert_response :forbidden
    event = Beskar::SecurityEvent.last
    assert_equal "authentication_blocked", event.event_type
    assert_equal "identity_conflict", event.metadata.dig("authentication", "reason")
    assert_nil event.user
    assert_equal 1, @limiter.check_ip_rate_limit(address(1))[:count]
    assert_equal 0, @limiter.check_account_rate_limit(@victim)[:count]
  end

  test "implicit identity denies a blank decoy" do
    User.expects(:authenticate_by).never
    implicit_login(1, user: {email_address: ""})
    assert_response :forbidden
  end

  test "implicit identity counts the top level account when the nested hash has none" do
    2.times { |i| implicit_login(i, password: "wrong", user: {other: "value"}) }
    assert_response :unauthorized
    implicit_login(3, user: {other: "value"})
    assert_response :too_many_requests
    assert_equal 2, @victim.security_events.login_failures.count
  end

  test "implicit identity accepts one identity repeated by parameter wrapping" do
    implicit_login(1, user: {email_address: @victim.email_address})
    assert_response :created
    assert_equal 1, @limiter.check_account_rate_limit(@victim)[:count]
  end

  test "implicit identity still supports nested login forms" do
    with_implicit_route do
      post "/implicit_session", headers: {"X-Forwarded-For" => address(1)},
        params: {nested_form: true, user: {email_address: @victim.email_address, password: "password123"}}
    end
    assert_response :created
    assert_equal 1, @limiter.check_account_rate_limit(@victim)[:count]
  end

  test "monitor mode and whitelisted addresses warn about contradictory fields without denying" do
    Beskar::Logger.stubs(:warn)
    Beskar::Logger.expects(:warn).with(regexp_matches(/contradictory identities/)).twice

    Beskar.configuration.monitor_only = true
    implicit_login(1, user: {email_address: "decoy@example.com"})
    assert_response :created

    Beskar.configuration.monitor_only = false
    Beskar.configuration.ip_whitelist = [address(2)]
    implicit_login(2, user: {email_address: "decoy@example.com"})
    assert_response :created
  end

  private

  def address(index) = "198.51.100.#{index + 1}"

  def login(path, index, password: "password123", **extra)
    post path, params: {email_address: @victim.email_address, password: password, **extra},
      headers: {"X-Forwarded-For" => address(index)}
  end

  def implicit_login(index, **options)
    with_implicit_route { login("/implicit_session", index, **options) }
  end

  def with_implicit_route(&block)
    with_routing do |routes|
      routes.draw { post "implicit_session", to: "login_identity_conflict_test/implicit_identity#create" }
      block.call
    end
  end
end
