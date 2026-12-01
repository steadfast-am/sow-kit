/**
 * Adds "Steadfast → Publish to kit" to the catalog Sheet.
 * Clicking it asks the host to rebuild the site, which reads this Sheet,
 * encrypts it and publishes it in a minute or two.
 *
 * Setup (once): Extensions → Apps Script, paste this file, save.
 * Project Settings → Script Properties → add KIT_DEPLOY_HOOK with the deploy hook URL from Cloudflare
 * (Workers & Pages → sow-kit → Settings → Builds → Deploy Hooks).
 * The older property NETLIFY_BUILD_HOOK still works while the kit is on Netlify; KIT_DEPLOY_HOOK wins when both are set.
 * Treat the URL like a password: anyone who has it can start a rebuild.
 */
function onOpen() {
  SpreadsheetApp.getUi().createMenu("Steadfast")
    .addItem("Publish to kit", "publishToKit")
    .addToUi();
}

function publishToKit() {
  const ui = SpreadsheetApp.getUi();
  const props = PropertiesService.getScriptProperties();
  const hook = props.getProperty("KIT_DEPLOY_HOOK") || props.getProperty("NETLIFY_BUILD_HOOK");
  if (!hook) { ui.alert("The deploy hook isn't set. Add KIT_DEPLOY_HOOK under Project Settings → Script Properties."); return; }
  const res = UrlFetchApp.fetch(hook, { method: "post", payload: "{}", contentType: "application/json", muteHttpExceptions: true });
  if (res.getResponseCode() >= 300) { ui.alert("The host didn't accept the request (" + res.getResponseCode() + "). Nothing was published."); return; }
  SpreadsheetApp.getActive().toast("Publishing. The kit updates in a minute or two.", "Steadfast", 8);
}
