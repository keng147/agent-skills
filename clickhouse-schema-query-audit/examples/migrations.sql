-- Example ClickHouse migrations for clickhouse-schema-query-audit

-- Table with multiple anti-patterns: CH002 (toDate partition), CH003 (Nullable in ORDER BY, uuid before tenant_id, Float64 money), CH004 (plain String dict cols, missing TTL)
CREATE TABLE analytics.raw_events
(
    event_id UUID,
    tenant_id UInt32,
    event_time DateTime,
    status Nullable(String),
    event_type String,
    country String,
    amount Float64
)
ENGINE = MergeTree()
PARTITION BY toDate(event_time)
ORDER BY (event_id, tenant_id, status, event_time);

-- Table missing ORDER BY / PRIMARY KEY (CH001)
CREATE TABLE analytics.broken_orders
(
    order_id UInt64,
    price Float32,
    currency String
)
ENGINE = ReplacingMergeTree();

-- Heavy OLTP mutation in migration (CH001)
ALTER TABLE analytics.raw_events UPDATE status = 'archived' WHERE event_time < now() - INTERVAL 30 DAY;

-- Clean, well-designed MergeTree table (should produce 0 findings)
CREATE TABLE analytics.clean_payments
(
    tenant_id UInt32,
    status LowCardinality(String),
    currency LowCardinality(String),
    event_time DateTime,
    order_id UInt64,
    amount Decimal(18, 2)
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(event_time)
ORDER BY (tenant_id, status, event_time, order_id)
TTL event_time + INTERVAL 365 DAY DELETE;
