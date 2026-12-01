// The kit's backend on Cloudflare Workers. The static site (index.html, assets, the encrypted catalog) is served
// from _site/ before this code runs; this Worker answers only what is not a file:
//   /api/proposals   publish, list, unpublish and sign the client proposals the Scope Builder creates
//   /<address>       the client's view of a published proposal
//   daily at 11:00 UTC: the check that ClickUp matches the proposal records
// It is the same behavior as the Netlify Functions in netlify/functions, with Cloudflare D1 in place of Netlify
// Blobs (see store.mjs). The server only ever holds ciphertext: the kit encrypts each proposal in the browser
// with a password the AM sets, and the client's signature is encrypted with the same key before it is sent.
// Publishing, listing and unpublishing need the team password (SITE_PASSWORD); signing needs a token derived
// from the proposal password.
import { createHash, timingSafeEqual } from "node:crypto";
import { Buffer } from "node:buffer";
import { validateTracking, validateOptions, pickOption } from "../netlify/functions/lib/validate.mjs";
import { getTask, notify } from "../netlify/functions/lib/clickup.mjs";
import { decide } from "../netlify/functions/lib/reconcile-rules.mjs";
import { SLUG, notFound, proposalResponse } from "../netlify/functions/lib/page.mjs";
import { proposalStore } from "./store.mjs";

const RESERVED = new Set(["api", "assets", "data", "tools", "netlify", "cloudflare", "index", "admin", "proposals"]);
const HEX64 = /^[0-9a-f]{64}$/;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

const sha = (x) => createHash("sha256").update(x).digest("hex");
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

function teamOk(req, env) {
  const want = (env.SITE_PASSWORD || "").trim();
  return !!want && same(sha(req.headers.get("x-team-password") || ""), sha(want));
}

async function api(req, env) {
  const url = new URL(req.url);
  const s = proposalStore(env.DB);
  try {
    if (req.method === "GET") {
      if (!teamOk(req, env)) return json({ error: "Team password required." }, 401);
      const out = (await s.list()).map((p) => ({ slug: p.slug, ...p.metadata }));
      out.sort((a, b) => String(b.updatedAt || "").localeCompare(String(a.updatedAt || "")));
      return json({ proposals: out });
    }

    if (req.method === "DELETE") {
      if (!teamOk(req, env)) return json({ error: "Team password required." }, 401);
      const slug = url.searchParams.get("slug") || "";
      const cur = SLUG.test(slug) ? await s.get(slug) : null;
      if (!cur) return json({ error: "No proposal at that address." }, 404);
      if (cur.rec.sig || !(await s.remove(slug))) return json({ error: "A signed proposal stays published as the record of the agreement." }, 409);
      const m = cur.metadata || {};
      if (m.clickupTask) await notify("withdraw", { taskId: m.clickupTask, address: `${url.origin}/${slug}` });
      return json({ ok: true });
    }

    if (req.method !== "POST") return json({ error: "Method not allowed." }, 405);
    let body;
    try { body = await req.json(); } catch { return json({ error: "Bad request." }, 400); }
    const slug = String(body.slug || "");
    if (!SLUG.test(slug) || slug.length > 80 || RESERVED.has(slug))
      return json({ error: "That address can't be used. Use lowercase letters, numbers and single hyphens." }, 400);

    if (body.action === "publish") {
      if (!teamOk(req, env)) return json({ error: "Team password required. Lock the kit and open it again." }, 401);
      const c = body.cipher || {};
      if (!B64.test(c.salt || "") || !B64.test(c.iv || "") || !B64.test(c.ct || "") || !Number.isInteger(c.iter) || c.iter < 100000 || !HEX64.test(body.authHash || ""))
        return json({ error: "The proposal didn't arrive intact. Try again." }, 400);
      const tracking = validateTracking(body);
      if (!tracking.ok) return json({ error: tracking.error }, 400);
      const options = validateOptions(body.options);
      if (!options.ok) return json({ error: options.error }, 400);
      const found = await s.get(slug), cur = found?.rec;
      if (cur?.sig) return json({ code: "signed", error: "signed" }, 409);
      if (cur && !body.overwrite) return json({ code: "exists", error: "exists" }, 409);
      const prev = found?.metadata || {};
      const now = new Date().toISOString();
      const rec = { v: 1, slug, cipher: { v: 1, iter: c.iter, salt: c.salt, iv: c.iv, ct: c.ct }, authHash: body.authHash, docHash: sha(c.ct),
        publishedAt: cur?.publishedAt || now, updatedAt: now, sig: null };
      const { clickupTask, total, sentBy, version } = tracking.value;
      const metadata = { title: String(body.title || "").slice(0, 200), company: String(body.company || "").slice(0, 200), tier: String(body.tier || "").slice(0, 4),
        publishedAt: rec.publishedAt, updatedAt: now, signedAt: null, docHash: rec.docHash,
        // A revision keeps the task link unless the kit sends a new task.
        clickupTask: clickupTask || prev.clickupTask || null, total, sentBy, version,
        // Several options: the client signs one; total above is the lead option's (see lib/validate.mjs)
        ...(options.value ? { options: options.value } : {}) };
      // The store refuses if a signature landed since the read above.
      if (!(await s.publish(slug, rec, metadata))) return json({ code: "signed", error: "signed" }, 409);
      const address = `${url.origin}/${slug}`;
      // A revision is an "overwrite" for the task it was already linked to; a task linked for the first time gets the
      // full "publish" (status to proposal sent, Sent By), even when the proposal itself is a revision.
      if (metadata.clickupTask)
        await notify(cur && prev.clickupTask === metadata.clickupTask ? "overwrite" : "publish", { taskId: metadata.clickupTask, address, total, sentBy, version });
      return json({ ok: true, slug, url: address, clickupTask: metadata.clickupTask });
    }

    if (body.action === "sign") {
      const found = await s.get(slug), cur = found?.rec;
      if (!cur) return json({ error: "This proposal is no longer published." }, 404);
      if (!HEX64.test(body.auth || "") || !same(sha(Buffer.from(body.auth, "hex")), cur.authHash))
        return json({ error: "This page couldn't confirm the password. Reload and try again." }, 403);
      if (cur.sig) return json({ error: "This proposal has already been signed." }, 409);
      if (body.docHash !== cur.docHash) return json({ error: "Steadfast updated this proposal after you opened it. Reload to read the current version." }, 409);
      const g = body.sig || {};
      if (!B64.test(g.iv || "") || !B64.test(g.ct || "") || g.ct.length > 3_000_000) return json({ error: "The signature didn't arrive intact. Try again." }, 400);
      const m = found.metadata || {};
      const chosen = pickOption(m.options, body.option);
      if (!chosen.ok) return json({ error: chosen.error }, 400);
      const opt = chosen.value; // null for a proposal with one scope
      const signedAt = new Date().toISOString();
      cur.sig = { iv: g.iv, ct: g.ct, signedAt, docHash: cur.docHash, ...(opt ? { option: opt } : {}),
        ip: req.headers.get("cf-connecting-ip") || "", ua: (req.headers.get("user-agent") || "").slice(0, 300) };
      // The store applies it only if the proposal is still unsigned and still this version.
      if (!(await s.sign(slug, cur, { ...m, signedAt, ...(opt ? { signedOption: opt.name, total: opt.total } : {}) })))
        return json({ error: "This proposal changed while you were signing. Reload to read the current version." }, 409);
      if (m.clickupTask)
        await notify("sign", { taskId: m.clickupTask, address: `${url.origin}/${slug}`, total: opt ? opt.total : m.total ?? null, signedAt, docHash: cur.docHash, option: opt?.name });
      return json({ ok: true, signedAt });
    }

    return json({ error: "Unknown action." }, 400);
  } catch (e) {
    return json({ error: "Server error: " + (e?.message || e) }, 500);
  }
}

async function proposalPage(slug, env) {
  if (!SLUG.test(slug)) return notFound();
  const found = await proposalStore(env.DB).get(slug);
  return found ? proposalResponse(slug, found.rec) : notFound();
}

/* Daily check that ClickUp matches the proposal records (docs/proposal-tracking-solution.md, section 4).
   For every proposal linked to a task: a signed proposal whose task is below "signed" is fixed; a published
   proposal whose task is still "lead" is fixed; an unsigned proposal older than 14 days gets one comment.
   Tasks at "complete" or outside the Pipeline space are left alone. Without CLICKUP_API_TOKEN it only logs.
   Cloudflare's free plan allows 50 outside requests per run, so each run stops before that and remembers where
   it stopped; the next day's run starts from there, so every proposal is reached in turn. */
const REQUEST_BUDGET = 45, PER_PROPOSAL = 8; // a proposal can need the task read plus up to seven writes

async function reconcile(env) {
  const dry = !(env.CLICKUP_API_TOKEN || "").trim();
  const site = String(env.SITE_URL || "").replace(/\/+$/, "");
  const s = proposalStore(env.DB);
  const linked = (await s.list()).filter((p) => p.metadata?.clickupTask).sort((a, b) => a.slug.localeCompare(b.slug));
  const marks = await s.marks("");
  const summary = { checked: 0, actions: 0, skipped: 0, errors: 0, left: 0, dryRun: dry };
  let used = 0; const http = (...a) => { used++; return fetch(...a); };
  // Start after the address the last run stopped at.
  const after = marks["reconcile/cursor"]?.after || "", start = Math.max(0, linked.findIndex((p) => p.slug > after));
  const order = [...linked.slice(start), ...linked.slice(0, start)];
  let last = "";

  for (const [i, p] of order.entries()) {
    if (used + PER_PROPOSAL > REQUEST_BUDGET) { summary.left = order.length - i; console.log(`[reconcile] request budget reached, ${summary.left} proposals wait for tomorrow`); break; }
    const meta = p.metadata; last = p.slug; summary.checked++;
    const ctx = { taskId: meta.clickupTask, address: `${site}/${p.slug}`, total: meta.total ?? null, sentBy: meta.sentBy ?? null, version: meta.version ?? null, signedAt: meta.signedAt ?? null, docHash: meta.docHash ?? null };
    if (dry) { console.log(`[reconcile dry-run] ${p.slug} -> task ${meta.clickupTask}: would GET the task and apply the rules (signedAt=${meta.signedAt || "none"}, publishedAt=${meta.publishedAt})`); continue; }

    let task = null;
    try { task = await getTask(meta.clickupTask, { fetch: http }); } catch (e) { summary.errors++; console.error(`[reconcile] ${p.slug} task ${meta.clickupTask}: ${e?.message || e}`); continue; }
    const nudgedAt = marks[`nudge/${p.slug}`]?.nudgedAt ?? null;

    for (const a of decide({ ...meta, nudgedAt }, task)) {
      if (a.event === "skip") { summary.skipped++; console.log(`[reconcile] ${p.slug}: skipped, ${a.reason}`); continue; }
      const r = await notify(a.event, ctx, { task, fetch: http });
      if (r?.error) { summary.errors++; continue; }
      summary.actions++;
      console.log(`[reconcile] ${p.slug}: ${a.event} (${a.reason})`);
      if (a.event === "nudge" && r?.comment) {
        try { await s.mark(`nudge/${p.slug}`, { nudgedAt: new Date().toISOString(), taskId: meta.clickupTask }); }
        catch (e) { summary.errors++; console.error(`[reconcile] ${p.slug}: could not record the nudge: ${e?.message || e}`); }
      }
    }
  }
  // Remember where this run stopped only when it left some for tomorrow; a full pass starts from the top again.
  if (summary.left || after) await s.mark("reconcile/cursor", { after: summary.left ? last : "" });
  console.log(`[reconcile] done: ${JSON.stringify(summary)}`);
  return summary;
}

export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname.replace(/\/+$/, "");
    if (path === "/api/proposals") return api(req, env);
    return proposalPage(path.replace(/^\/+/, ""), env);
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(reconcile(env));
  },
};
