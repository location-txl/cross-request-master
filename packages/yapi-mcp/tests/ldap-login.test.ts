import assert from "node:assert/strict";
import { test } from "node:test";
import axios from "axios";
import { YApiAuthService } from "../src/services/yapi/auth";
import { YApiAuthCache } from "../src/services/yapi/authCache";
import { runConfig } from "../src/cli/commands/config";
import { runLogin } from "../src/cli/commands/login";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

test("LDAP and site use their own endpoint; persist LDAP for subsequent login", async () => {
  const originalPost = axios.post;
  const originalSave = YApiAuthCache.prototype.saveSession;
  const dir = mkdtempSync(path.join(tmpdir(), "yapi-ldap-"));
  const config = path.join(dir, "config.toml");
  const calls: { url: string; data: unknown }[] = [];
  try {
    YApiAuthCache.prototype.saveSession = () => {};
    axios.post = (async (url: string, data: unknown) => {
      calls.push({ url, data });
      return {
        headers: { "set-cookie": ["_yapi_token=test; Path=/", "_yapi_uid=42; Path=/"] },
        data: { errcode: 0 },
      };
    }) as typeof axios.post;
    for (const loginType of ["site", "ldap"]) {
      const service = new YApiAuthService(
        "https://yapi.example.com/",
        "employee",
        "test-password",
        "error",
        { loginType },
      );
      assert.equal(
        await service.getCookieHeaderWithLogin({ forceLogin: true }),
        "_yapi_token=test; _yapi_uid=42",
      );
    }
    assert.deepEqual(calls, [
      {
        url: "https://yapi.example.com/api/user/login",
        data: { email: "employee", password: "test-password" },
      },
      {
        url: "https://yapi.example.com/api/user/login_by_ldap",
        data: { email: "employee", password: "test-password" },
      },
    ]);
    assert.equal(
      await runConfig("init", {
        config,
        baseUrl: "https://yapi.example.com",
        authMode: "global",
        loginType: "ldap",
      }),
      0,
    );
    assert.equal(await runLogin({ config, email: "employee", password: "test-password" }), 0);
    assert.match(readFileSync(config, "utf8"), /login_type = "ldap"/);
    assert.match(readFileSync(config, "utf8"), /email = "employee"/);
    assert.equal(statSync(config).mode & 0o777, 0o600);
    assert.equal(await runLogin({ config }), 0);
    assert.equal(calls.at(-1)?.url, "https://yapi.example.com/api/user/login_by_ldap");
    assert.throws(
      () =>
        new YApiAuthService("https://yapi.example.com", "", "", "error", { loginType: "invalid" }),
      /invalid login type/,
    );
    axios.post = (async () => ({
      headers: {},
      data: { errcode: 401, errmsg: "LDAP rejected" },
    })) as typeof axios.post;
    await assert.rejects(
      new YApiAuthService("https://yapi.example.com", "employee", "wrong", "error", {
        loginType: "ldap",
      }).getCookieHeaderWithLogin({ forceLogin: true }),
      /LDAP rejected/,
    );
  } finally {
    axios.post = originalPost;
    YApiAuthCache.prototype.saveSession = originalSave;
    rmSync(dir, { recursive: true, force: true });
  }
});
