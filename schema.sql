CREATE TABLE IF NOT EXISTS parcels (
  id TEXT PRIMARY KEY, size INTEGER NOT NULL, expires INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('uploading','ready','claiming','deleting')),
  claim TEXT, claim_until INTEGER, created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS parcels_expiry ON parcels(expires);
CREATE TABLE IF NOT EXISTS counters (key TEXT PRIMARY KEY, n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS short_parcels (
 id TEXT PRIMARY KEY REFERENCES parcels(id) ON DELETE CASCADE,
 wrapped_key TEXT NOT NULL, password_mac TEXT, upload_mac TEXT NOT NULL
);
