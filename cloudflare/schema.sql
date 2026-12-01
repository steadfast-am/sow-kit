-- Published proposals on Cloudflare D1 (the database bound to the Worker as DB).
-- Run once per database:  npx wrangler d1 execute sow-kit --remote --file cloudflare/schema.sql
--
-- proposals: one row per address. "rec" is the record without its two large fields, "meta" is what the kit lists
--   (title, company, total, ClickUp task...). doc_hash and signed_at are also columns so a write can be made
--   conditional on them: a signed proposal can never be overwritten, and a proposal can be signed only once.
-- chunks: the two large fields, split into rows under D1's 2 MB row limit. part "ct" is the encrypted proposal,
--   part "sig" the encrypted signature.
-- tracking: small markers kept apart from the proposals (the 14-day nudge marker the nightly check writes).
CREATE TABLE IF NOT EXISTS proposals (
  slug       TEXT PRIMARY KEY,
  rec        TEXT NOT NULL,
  meta       TEXT NOT NULL,
  doc_hash   TEXT NOT NULL,
  signed_at  TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS chunks (
  slug TEXT NOT NULL,
  part TEXT NOT NULL,
  n    INTEGER NOT NULL,
  data TEXT NOT NULL,
  PRIMARY KEY (slug, part, n)
);
CREATE TABLE IF NOT EXISTS tracking (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
