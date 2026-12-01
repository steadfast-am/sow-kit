// Proposal storage on Cloudflare D1 (see schema.sql). D1 reads its own writes, which the publish and sign checks
// depend on. The encrypted proposal and the encrypted signature can each run to several megabytes, past D1's 2 MB
// row limit, so they are kept as chunk rows and put back together on read.
const CHUNK = 1_000_000; // characters; base64 is one byte each, so half the row limit

const split = (s) => { const out = []; for (let i = 0; i < s.length; i += CHUNK) out.push(s.slice(i, i + CHUNK)); return out; };
const changed = (r) => r?.meta?.changes ?? 0;

export function proposalStore(db) {
  const parts = async (slug) => {
    const { results } = await db.prepare("SELECT part, data FROM chunks WHERE slug = ? ORDER BY part, n").bind(slug).all();
    const out = { ct: "", sig: "" };
    for (const r of results) out[r.part] = (out[r.part] || "") + r.data;
    return out;
  };

  return {
    // Every address with what the kit lists about it, newest change first. One query, no ciphertext.
    async list() {
      const { results } = await db.prepare("SELECT slug, meta FROM proposals ORDER BY updated_at DESC").all();
      return results.map((r) => ({ slug: r.slug, metadata: JSON.parse(r.meta) }));
    },

    // The whole record, as it was published: { rec, metadata }, or null when nothing is at that address.
    async get(slug) {
      const row = await db.prepare("SELECT rec, meta FROM proposals WHERE slug = ?").bind(slug).first();
      if (!row) return null;
      const rec = JSON.parse(row.rec), p = await parts(slug);
      rec.cipher.ct = p.ct;
      if (rec.sig) rec.sig.ct = p.sig;
      return { rec, metadata: JSON.parse(row.meta) };
    },

    // Publish or revise. One transaction, and every statement refuses to touch a signed proposal, so a signature
    // that lands while a revision is being published always wins. Returns false when it was refused.
    async publish(slug, rec, metadata) {
      const ct = rec.cipher.ct, slim = { ...rec, cipher: { ...rec.cipher, ct: "" } };
      const unsigned = "NOT EXISTS (SELECT 1 FROM proposals WHERE slug = ? AND signed_at IS NOT NULL)";
      const res = await db.batch([
        db.prepare(`DELETE FROM chunks WHERE slug = ? AND ${unsigned}`).bind(slug, slug),
        ...split(ct).map((data, n) => db.prepare(`INSERT INTO chunks (slug, part, n, data) SELECT ?, 'ct', ?, ? WHERE ${unsigned}`).bind(slug, n, data, slug)),
        db.prepare(`INSERT INTO proposals (slug, rec, meta, doc_hash, signed_at, updated_at) VALUES (?, ?, ?, ?, NULL, ?)
          ON CONFLICT(slug) DO UPDATE SET rec = excluded.rec, meta = excluded.meta, doc_hash = excluded.doc_hash, updated_at = excluded.updated_at
          WHERE proposals.signed_at IS NULL`).bind(slug, JSON.stringify(slim), JSON.stringify(metadata), rec.docHash, rec.updatedAt),
      ]);
      return changed(res[res.length - 1]) === 1;
    },

    // Record the signature. One transaction, and it applies only while the proposal is unsigned and still the
    // version the client read (docHash), so two signatures, or a signature on a replaced version, cannot both land.
    async sign(slug, rec, metadata) {
      const sigCt = rec.sig.ct, slim = { ...rec, cipher: { ...rec.cipher, ct: "" }, sig: { ...rec.sig, ct: "" } };
      const open = "EXISTS (SELECT 1 FROM proposals WHERE slug = ? AND signed_at IS NULL AND doc_hash = ?)";
      const res = await db.batch([
        ...split(sigCt).map((data, n) => db.prepare(`INSERT INTO chunks (slug, part, n, data) SELECT ?, 'sig', ?, ? WHERE ${open}`).bind(slug, n, data, slug, rec.docHash)),
        db.prepare("UPDATE proposals SET rec = ?, meta = ?, signed_at = ?, updated_at = ? WHERE slug = ? AND signed_at IS NULL AND doc_hash = ?")
          .bind(JSON.stringify(slim), JSON.stringify(metadata), rec.sig.signedAt, rec.sig.signedAt, slug, rec.docHash),
      ]);
      return changed(res[res.length - 1]) === 1;
    },

    // Unpublish. Refuses a signed proposal: it is the record of the agreement. Returns false when it was refused.
    async remove(slug) {
      const res = await db.batch([
        db.prepare("DELETE FROM chunks WHERE slug = ? AND NOT EXISTS (SELECT 1 FROM proposals WHERE slug = ? AND signed_at IS NOT NULL)").bind(slug, slug),
        db.prepare("DELETE FROM proposals WHERE slug = ? AND signed_at IS NULL").bind(slug),
      ]);
      return changed(res[1]) === 1;
    },

    // Small markers kept apart from the proposals (the nightly check's nudge marker).
    async marks(prefix) {
      const { results } = await db.prepare("SELECT key, value FROM tracking WHERE key LIKE ?").bind(prefix + "%").all();
      return Object.fromEntries(results.map((r) => [r.key, JSON.parse(r.value)]));
    },
    async mark(key, value) {
      await db.prepare("INSERT INTO tracking (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind(key, JSON.stringify(value)).run();
    },
  };
}
