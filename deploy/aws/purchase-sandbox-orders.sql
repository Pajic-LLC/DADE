-- Commercial orders are independent of expiring beta invitations.
-- Only test-mode payments can currently be accepted by the checkout route.
CREATE TABLE IF NOT EXISTS chomp_orders (
 id TEXT PRIMARY KEY,
 ucid TEXT NOT NULL CHECK(length(ucid)=8),
 asset TEXT NOT NULL CHECK(asset='us.pajic.chomp'),
 currency TEXT NOT NULL CHECK(currency='usd'),
 subtotal INTEGER NOT NULL CHECK(subtotal IN (1299,1499)),
 mode TEXT NOT NULL CHECK(mode='test'),
 status TEXT NOT NULL CHECK(status IN ('pending','paid','refund_review','refunded','dispute_review','region_review','expired')),
 stripe_price TEXT NOT NULL,
 region TEXT NOT NULL CHECK(region IN ('US','EU')),
 tax_use TEXT NOT NULL CHECK(tax_use IN ('personal','business')),
 stripe_session TEXT UNIQUE,
 payment_intent TEXT UNIQUE,
 total INTEGER,
 tax_amount INTEGER,
 billing_country TEXT,
 terms_version TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 updated_at INTEGER NOT NULL,
 CHECK((region='US' AND subtotal=1299) OR (region='EU' AND subtotal=1499)),
 UNIQUE(ucid,asset,mode)
);
CREATE TABLE IF NOT EXISTS chomp_payment_events (
 event_id TEXT PRIMARY KEY,
 event_type TEXT NOT NULL,
 order_id TEXT NOT NULL REFERENCES chomp_orders(id),
 received_at INTEGER NOT NULL
);
-- Durable outbox. Never mark fulfilled until the issuer returns a verified
-- permanent entitlement reference. Test orders cannot enter live fulfillment.
CREATE TABLE IF NOT EXISTS chomp_fulfillment (
 order_id TEXT PRIMARY KEY REFERENCES chomp_orders(id),
 action TEXT NOT NULL CHECK(action IN ('issue','block')),
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','complete')),
 mode TEXT NOT NULL CHECK(mode='test'),
 revision INTEGER NOT NULL DEFAULT 1,
 receipt TEXT,
 updated_at INTEGER NOT NULL
);
