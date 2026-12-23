module Beskar
  # Public extension point for IP ban changes. Events are published through
  # ActiveSupport::Notifications only after the writing transaction commits, so
  # retried or rolled-back coordination blocks never reach subscribers.
  #
  # Subscribers run synchronously in the committing thread, which may be the
  # middleware request path. Keep them fast: enqueue a job, never call a
  # network API inline. Expiry is time-based and publishes nothing when a ban
  # lapses; external mirrors must reconcile against BannedIp.active.
  module BanEvents
    CREATED = "ban_created.beskar"
    UPDATED = "ban_updated.beskar"
    REMOVED = "ban_removed.beskar"
    NAMES = {created: CREATED, updated: UPDATED, removed: REMOVED}.freeze
    ALL = /\Aban_(?:created|updated|removed)\.beskar\z/

    class << self
      # Snapshot of the committed ban state. Free-form details and metadata are
      # deliberately excluded; subscribers needing more can load the record.
      def payload_for(ban)
        {
          ban_id: ban.id,
          ip_address: ban.ip_address,
          reason: ban.reason,
          permanent: ban.permanent?,
          banned_at: ban.banned_at,
          expires_at: ban.expires_at,
          violation_count: ban.violation_count,
          active: !ban.destroyed? && ban.active?
        }.freeze
      end

      # Subscriber failures are logged, never raised: an extension must not
      # turn a committed ban into an error for the request that created it.
      def instrument(name, ban)
        ActiveSupport::Notifications.instrument(name, payload_for(ban))
      rescue => error
        Beskar::Logger.warn("Ban event subscriber failed (#{error.class})", component: :BanEvents)
      end

      # Returns the subscriber; pass it to ActiveSupport::Notifications.unsubscribe.
      # The block receives an ActiveSupport::Notifications::Event.
      def subscribe(kind = :all, &block)
        raise ArgumentError, "A block is required" unless block
        pattern = (kind == :all) ? ALL : NAMES.fetch(kind) { raise ArgumentError, "Unknown ban event #{kind.inspect}" }
        ActiveSupport::Notifications.subscribe(pattern, &block)
      end
    end
  end
end
