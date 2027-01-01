import {gateway} from "./gateway.mjs";

export default gateway("models", async (env, entry, authorization, signal) => {
  if (!/^sha256:[0-9a-f]{64}$/.test(entry.manifest)) return false;
  // Freighter filesystem pull access alone admits every registered user.
  const bytes = new TextEncoder().encode(authorization.slice("Bearer ".length));
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
  const grants = JSON.parse(env.MODEL_GRANTS);
  const readers = grants[entry.id+"@"+(entry.native===true?"native":entry.sha)];
  if (!Array.isArray(readers) || !readers.includes(Array.from(hash,b=>b.toString(16).padStart(2,"0")).join(""))) return false;
  const url = "https://freighter.internal/v2/"+entry.id+"/manifests/"+entry.manifest;
  const r = await env.FREIGHTER.fetch(url, {
    method:"HEAD", headers:{authorization,accept:"application/vnd.oci.image.manifest.v1+json"},
    redirect:"manual", signal
  });
  return r.status===200 && r.headers.get("docker-content-digest")===entry.manifest;
});
