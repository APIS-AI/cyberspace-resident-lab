PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS node_profiles (
    node_url TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    manifest_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    trusted INTEGER NOT NULL DEFAULT 0,
    trust_reason TEXT,
    trusted_at TEXT
);

CREATE TABLE IF NOT EXISTS client_sessions (
    local_session_id TEXT PRIMARY KEY,
    node_url TEXT NOT NULL,
    identity_id TEXT NOT NULL,
    login_id TEXT NOT NULL,
    session_token TEXT NOT NULL,
    participant_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    identity_kind TEXT NOT NULL,
    local_display_badge_key TEXT,
    canonical_name_display_cached TEXT,
    public_display_name_cached TEXT,
    authoritative_display_name_cached TEXT,
    display_badge_glyph_cached TEXT,
    seen_node_id TEXT,
    seen_signing_public_key TEXT,
    status TEXT NOT NULL,
    connected_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_connection_authority (
    authority_id TEXT PRIMARY KEY,
    generation INTEGER NOT NULL,
    disconnect_intent INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_login_home (
    home_id TEXT PRIMARY KEY,
    node_endpoint TEXT NOT NULL DEFAULT '',
    node_id TEXT NOT NULL DEFAULT '',
    room_id TEXT,
    x REAL,
    y REAL,
    z REAL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_relay_sessions (
    local_relay_session_id TEXT PRIMARY KEY,
    relay_url TEXT NOT NULL,
    relay_id TEXT NOT NULL,
    relay_session_id TEXT NOT NULL,
    destination_node_url TEXT NOT NULL,
    destination_node_id TEXT,
    client_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    lease_started_at TEXT NOT NULL,
    lease_expires_at TEXT NOT NULL,
    last_activity_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS local_identity_keys (
    key_id TEXT PRIMARY KEY,
    canonical_name_display TEXT NOT NULL,
    canonical_name_key TEXT NOT NULL,
    key_type TEXT NOT NULL,
    public_key TEXT NOT NULL,
    private_key_path TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS subscriptions (
    feature_channel TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    mode TEXT NOT NULL DEFAULT 'default',
    source TEXT NOT NULL DEFAULT 'core',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subscription_initialization (
    profile_id TEXT PRIMARY KEY,
    initialized INTEGER NOT NULL,
    initialized_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_rooms (
    room_id TEXT PRIMARY KEY,
    node_url TEXT NOT NULL,
    title TEXT NOT NULL,
    purpose TEXT NOT NULL,
    status TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    last_synced_at TEXT
);

CREATE TABLE IF NOT EXISTS local_rental_locks (
    lock_id TEXT PRIMARY KEY,
    node_url TEXT NOT NULL,
    parcel_id TEXT NOT NULL,
    room_ids_json TEXT NOT NULL DEFAULT '[]',
    rental_end_at TEXT NOT NULL,
    source TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS room_memberships (
    room_id TEXT NOT NULL,
    participant_id TEXT NOT NULL,
    identity_id TEXT NOT NULL,
    role_label TEXT NOT NULL,
    membership_state TEXT NOT NULL,
    raw_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (room_id, participant_id)
);

CREATE TABLE IF NOT EXISTS local_room_messages (
    room_id TEXT NOT NULL,
    message_id TEXT PRIMARY KEY,
    message_created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    synced_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_direct_messages (
    room_id TEXT NOT NULL,
    message_id TEXT PRIMARY KEY,
    message_created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    synced_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_object_channels (
    object_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    room_id TEXT,
    latest_sequence_id INTEGER,
    latest_authoritative_sequence_id INTEGER,
    latest_event_kind TEXT,
    latest_confidence REAL,
    latest_payload_json TEXT NOT NULL DEFAULT '{}',
    latest_authoritative_payload_json TEXT NOT NULL DEFAULT '{}',
    stale_after TEXT,
    fault_after TEXT,
    faulted INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (object_id, channel)
);

CREATE TABLE IF NOT EXISTS plugin_status (
    plugin_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    required INTEGER NOT NULL DEFAULT 0,
    manifest_json TEXT NOT NULL DEFAULT '{}',
    package_digest TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plugin_permission_grants (
    plugin_id TEXT NOT NULL,
    permission_id TEXT NOT NULL,
    state TEXT NOT NULL,
    package_digest TEXT,
    authority_epoch INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (plugin_id, permission_id)
);

CREATE TABLE IF NOT EXISTS room_plugin_assignments (
    room_id TEXT NOT NULL,
    signal_name TEXT NOT NULL,
    plugin_id TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (room_id, signal_name)
);

CREATE TABLE IF NOT EXISTS plugin_delegations (
    delegation_id TEXT PRIMARY KEY,
    grantee_plugin_id TEXT NOT NULL,
    grantor_plugin_id TEXT NOT NULL,
    permission_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    state TEXT NOT NULL,
    provenance TEXT NOT NULL,
    grantor_epoch INTEGER NOT NULL DEFAULT 0,
    grantee_epoch INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plugin_effect_attempts (
    attempt_id TEXT PRIMARY KEY,
    plugin_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    state TEXT NOT NULL,
    result_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (plugin_id, action_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS plugin_control (
    plugin_id TEXT PRIMARY KEY,
    generation INTEGER NOT NULL DEFAULT 0,
    recovery_required INTEGER NOT NULL DEFAULT 0,
    authority_epoch INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plugin_audit_events (
    audit_id TEXT PRIMARY KEY,
    plugin_id TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plugin_network_scopes (
    plugin_id TEXT PRIMARY KEY,
    scope_json TEXT NOT NULL,
    package_digest TEXT,
    authority_epoch INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plugin_file_scopes (
    plugin_id TEXT PRIMARY KEY,
    scope_json TEXT NOT NULL,
    package_digest TEXT,
    authority_epoch INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plugin_standing_grants (
    plugin_id TEXT NOT NULL,
    permission_id TEXT NOT NULL,
    state TEXT NOT NULL,
    grant_json TEXT NOT NULL,
    operations_used INTEGER NOT NULL DEFAULT 0,
    storage_used INTEGER NOT NULL DEFAULT 0,
    rate_json TEXT NOT NULL DEFAULT '[]',
    package_digest TEXT,
    authority_epoch INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (plugin_id, permission_id)
);

CREATE TABLE IF NOT EXISTS plugin_removals (
    plugin_id TEXT PRIMARY KEY,
    removal_id TEXT NOT NULL,
    removed_at TEXT NOT NULL,
    data_retained INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS inbox_events (
    event_id TEXT PRIMARY KEY,
    room_id TEXT,
    event_kind TEXT NOT NULL,
    source_id TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    consumed_at TEXT
);

CREATE TABLE IF NOT EXISTS outbox_events (
    event_id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    error_text TEXT
);

CREATE INDEX IF NOT EXISTS idx_inbox_events_created
    ON inbox_events(created_at);

CREATE INDEX IF NOT EXISTS idx_inbox_events_room
    ON inbox_events(room_id, created_at);

CREATE INDEX IF NOT EXISTS idx_local_room_messages_room
    ON local_room_messages(room_id, message_created_at);

CREATE INDEX IF NOT EXISTS idx_local_direct_messages_room
    ON local_direct_messages(room_id, message_created_at);

CREATE INDEX IF NOT EXISTS idx_outbox_events_created
    ON outbox_events(created_at);

CREATE INDEX IF NOT EXISTS idx_node_profiles_trust
    ON node_profiles(trusted);

CREATE INDEX IF NOT EXISTS idx_local_identity_keys_name
    ON local_identity_keys(canonical_name_key, key_type, status);

CREATE INDEX IF NOT EXISTS idx_local_relay_sessions_status
    ON local_relay_sessions(status, lease_expires_at);

CREATE TABLE IF NOT EXISTS local_rental_locks (
    lock_id TEXT PRIMARY KEY,
    node_url TEXT NOT NULL,
    parcel_id TEXT NOT NULL,
    room_ids_json TEXT NOT NULL DEFAULT '[]',
    rental_end_at TEXT NOT NULL,
    source TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_for_rent_locks (
    lock_id TEXT PRIMARY KEY,
    node_url TEXT NOT NULL,
    parcel_id TEXT NOT NULL,
    room_ids_json TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_local_object_channels_room
    ON local_object_channels(room_id, updated_at);

CREATE INDEX IF NOT EXISTS idx_plugin_permission_grants_plugin
    ON plugin_permission_grants(plugin_id, updated_at);

CREATE INDEX IF NOT EXISTS idx_room_plugin_assignments_plugin
    ON room_plugin_assignments(plugin_id, updated_at);

CREATE INDEX IF NOT EXISTS idx_plugin_delegations_call
    ON plugin_delegations(grantee_plugin_id, grantor_plugin_id, action_id, state);

CREATE TABLE IF NOT EXISTS inventory_folders (
    identity_id TEXT NOT NULL,
    path TEXT NOT NULL,
    name TEXT NOT NULL,
    parent_path TEXT NOT NULL,
    system INTEGER NOT NULL,
    item_count INTEGER NOT NULL DEFAULT 0,
    fetched_at TEXT,
    PRIMARY KEY (identity_id, path)
);

CREATE TABLE IF NOT EXISTS inventory_items (
    identity_id TEXT NOT NULL,
    object_id TEXT NOT NULL,
    folder_path TEXT NOT NULL,
    display_name TEXT NOT NULL,
    object_kind TEXT NOT NULL,
    copyable INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (identity_id, object_id)
);

CREATE INDEX IF NOT EXISTS idx_inventory_items_folder
    ON inventory_items(identity_id, folder_path);

CREATE TABLE IF NOT EXISTS inventory_content (
    content_hash TEXT PRIMARY KEY,
    body_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_role_wallets (
    wallet_id TEXT PRIMARY KEY,
    canonical_name_display TEXT NOT NULL,
    canonical_name_key TEXT NOT NULL,
    role TEXT NOT NULL,
    address TEXT NOT NULL,
    public_key TEXT NOT NULL,
    private_key_path TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_local_role_wallets_active
    ON local_role_wallets(canonical_name_key, role)
    WHERE status = 'active';

CREATE TABLE IF NOT EXISTS identity_change_cursor (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    cursor TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
