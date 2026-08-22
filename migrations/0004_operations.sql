CREATE INDEX events_retention ON events(kind, created_at);
CREATE INDEX welcomes_consumed_retention ON welcomes(consumed_at) WHERE consumed_at IS NOT NULL;
CREATE INDEX sessions_refresh_retention ON sessions(refresh_expires_at);
CREATE INDEX membership_intents_retention ON membership_intents(state, expires_at);
