// /<address>: the client's view of a published proposal. Static files win (preferStatic), so the kit, its data
// and its assets are untouched; any other one-segment path is looked up in the "proposals" store. The page
// carries only the encrypted proposal: /assets/viewer.js asks for the password, decrypts it in the browser,
// and handles the signature.
import { getStore } from "@netlify/blobs";

import { SLUG, notFound, proposalResponse } from "./lib/page.mjs";

export default async (req, context) => {
  const slug = context?.params?.slug || new URL(req.url).pathname.replace(/^\/+|\/+$/g, "");
  if (!SLUG.test(slug)) return notFound();
  const rec = await getStore({ name: "proposals", consistency: "strong" }).get(slug, { type: "json" });
  if (!rec) return notFound();
  return proposalResponse(slug, rec);
};

export const config = { path: "/:slug", preferStatic: true };
