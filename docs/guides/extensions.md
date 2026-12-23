# Extensions and ban events

Beskar publishes IP ban changes through `ActiveSupport::Notifications` so that
host code and plugin gems (for example, mirroring bans to an edge firewall) can
react without patching the engine. These event names and payload keys are a
stable public API.

## Events

| Event | Published when |
|-------|----------------|
| `ban_created.beskar` (`Beskar::BanEvents::CREATED`) | A ban row is created: `BannedIp.ban!` for a new address, a WAF or quota auto-ban, or a dashboard create. |
| `ban_updated.beskar` (`Beskar::BanEvents::UPDATED`) | A stored ban changes: escalation through `ban!`, `extend_ban!`, or a dashboard update, extend, or make-permanent action. Saves without changes publish nothing. |
| `ban_removed.beskar` (`Beskar::BanEvents::REMOVED`) | A ban row is deleted: `BannedIp.unban!`, `#unban!`, a dashboard unban, or `BannedIp.cleanup_expired!`. |

Every event carries the same frozen payload, a snapshot of the committed ban:

```ruby
{
  ban_id: 42,
  ip_address: "203.0.113.10",
  reason: "waf_violation",
  permanent: false,
  banned_at: Time,        # UTC
  expires_at: Time,       # nil for permanent bans
  violation_count: 2,
  active: true            # false for removed or already-expired bans
}
```

Free-form `details` and `metadata` are deliberately excluded. A subscriber that
needs them can load `Beskar::BannedIp.find_by(id: payload[:ban_id])`.

## Subscribing

```ruby
# config/initializers/beskar_extensions.rb
Beskar::BanEvents.subscribe do |event|          # all ban events
  EdgeBanSyncJob.perform_later(event.name, event.payload[:ip_address])
end

Beskar::BanEvents.subscribe(:removed) do |event| # :created, :updated, :removed, or :all
  # ...
end
```

`subscribe` returns the subscriber; pass it to
`ActiveSupport::Notifications.unsubscribe` to stop listening. Subscribing to the
constants directly with `ActiveSupport::Notifications.subscribe` works as well.

## Delivery contract

- **After commit only.** Events are published after the writing transaction
  commits. Coordination blocks that are retried or rolled back publish nothing.
  When several bans change in one transaction (a dashboard bulk action), each
  changed ban publishes one event after that transaction commits.
- **Synchronous and in-process.** Subscribers run in the committing thread, which
  can be the request middleware that just banned a scanner. Keep subscribers
  fast: enqueue a job and never call a network API inline.
- **Isolated failures.** An exception raised by a subscriber is logged as
  `Ban event subscriber failed (<class>)` and swallowed; the ban stays committed
  and the triggering request is unaffected. Other subscribers still run.
- **At most once, not guaranteed.** A process crash between commit and
  publication loses the event. Treat events as a latency optimization, not the
  source of truth.

## Expiry and reconciliation

Temporary bans expire by time. Nothing is published at the moment a ban lapses;
the row stays until `BannedIp.cleanup_expired!` deletes it, which then publishes
`ban_removed.beskar`. An external mirror must therefore reconcile periodically
against the authoritative scope:

```ruby
desired = Beskar::BannedIp.active.find_each.map { |ban| Beskar::BanEvents.payload_for(ban) }
```

`Beskar::BanEvents.payload_for` produces the same shape as event payloads, so
reconciliation and event handling can share code. Before mirroring a ban outside
the application, also consider monitor-only mode
([monitor-only mode](../operations/monitor-only-mode.md)) and the IP whitelist,
and make sure client addresses are resolved correctly behind proxies.
