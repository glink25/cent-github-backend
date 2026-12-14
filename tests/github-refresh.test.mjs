import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("legacy refresh request and GitHub error mapping", async t => {
    const dir = mkdtempSync(join(tmpdir(), "cent-worker-"));
    t.after(() => rmSync(dir, {recursive:true}));
    const file = join(dir, "worker.mjs");
    execFileSync("node_modules/.bin/esbuild", ["src/index.ts", "--bundle", "--platform=node", "--format=esm", "--outfile=" + file]);
    const { default: app } = await import(file);
    const bundle = { access_token:"new", refresh_token:"rotated", expires_in:28800, refresh_token_expires_in:15897600 };
    let requests = 0;
    for (const [status, data, expected, code] of [
        [200, bundle, 200], [200, bundle, 200],
        [200, {error:"bad_refresh_token"}, 400, "refresh_token_invalid"],
        [400, {error:"bad_refresh_token"}, 400, "refresh_token_invalid"],
        [200, {error:"incorrect_client_credentials"}, 502, "refresh_unavailable"],
        [429, {error:"bad_refresh_token"}, 502, "refresh_unavailable"],
        [503, null, 502, "refresh_unavailable"], [0, null, 502, "refresh_unavailable"],
    ]) {
        globalThis.fetch = async (_, req) => {
            requests++;
            assert.equal(JSON.parse(req.body).refresh_token, "previous");
            if (!status) throw new Error("offline");
            return Response.json(data, {status});
        };
        const response = await app.request("/api/github-oauth/refresh-token", {
            method:"POST", body:JSON.stringify({refreshToken:"previous"}),
        }, { GITHUB_CLIENT_ID:"id", GITHUB_CLIENT_SECRET:"secret" });
        assert.equal(response.status, expected);
        const result = await response.json();
        if (expected === 200) assert.deepEqual(result, bundle);
        else assert.equal(result.code, code);
    }
    assert.equal(requests, 8);
});
