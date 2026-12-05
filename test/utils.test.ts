import { describe, expect, it } from "vitest";
import {
  filterUrlQueryParams,
  getUrlInfo,
  isSLinkEligibleUrl,
  normalizeSLinkUrl,
  toURL,
} from "../src/utils.js";
import { parseSLinkUrl } from "../src/core/utils.js";

describe("public URL utilities", () => {
  it("shares a detached normalized URL instance and parsed metadata internally", () => {
    const input = new URL("HTTPS://WWW.EXAMPLE.COM:443/path/");
    const parsed = parseSLinkUrl(input);

    expect(parsed.url).toBeInstanceOf(URL);
    expect(parsed.url).not.toBe(input);
    expect(parsed.normalizedUrl).toBe(parsed.url.href);
    expect(parsed.normalizedUrl).toBe("https://www.example.com/path/");
    expect(parsed.urlInfo?.domain).toBe("example.com");
    expect(input.href).toBe("https://www.example.com/path/");

    const ineligible = parseSLinkUrl("https://localhost/path");
    expect(ineligible.urlInfo).toBeNull();
    expect(ineligible.url.href).toBe("https://localhost/path");
  });

  it("converts strings and copies URL instances without mutating the source", () => {
    const input = new URL("HTTPS://EXAMPLE.COM:443/path?a=1");
    const original = input.href;
    const parsed = toURL(input);

    expect(parsed).toBeInstanceOf(URL);
    expect(parsed).not.toBe(input);
    expect(parsed.href).toBe("https://example.com/path?a=1");
    expect(input.href).toBe(original);
    expect(toURL("https://example.com").href).toBe("https://example.com/");
  });

  it("normalizes and validates an SLink-eligible URL", () => {
    const normalized = normalizeSLinkUrl("HTTPS://WWW.EXAMPLE.COM:443/path/");
    expect(normalized.href).toBe("https://www.example.com/path/");
    expect(() => normalizeSLinkUrl("ftp://example.com/file")).toThrow();
    expect(() => normalizeSLinkUrl("https://user:pass@example.com/")).toThrow();
    expect(() => normalizeSLinkUrl("https://localhost/path")).toThrow();
  });

  it("keeps only included decoded query names and preserves duplicates and order", () => {
    const input = new URL("https://example.com/path?a=1&v=one&utm_source=x&v=two");
    const filtered = filterUrlQueryParams(input, {
      mode: "include",
      keys: ["v", "a"],
    });

    expect(Array.from(filtered.searchParams.entries())).toEqual([
      ["a", "1"],
      ["v", "one"],
      ["v", "two"],
    ]);
    expect(input.search).toBe("?a=1&v=one&utm_source=x&v=two");
  });

  it("removes excluded decoded query names while preserving everything else", () => {
    const filtered = filterUrlQueryParams(
      "https://example.com/path?v=abc&utm_source=one&ref=home&list=PL1",
      { mode: "exclude", keys: ["utm_source", "ref"] },
    );
    expect(Array.from(filtered.searchParams.entries())).toEqual([
      ["v", "abc"],
      ["list", "PL1"],
    ]);
  });

  it("treats empty include and exclude lists as useful identities", () => {
    const input = "https://example.com/path?a=1";
    expect(filterUrlQueryParams(input, { mode: "include", keys: [] }).search).toBe("");
    expect(filterUrlQueryParams(input, { mode: "exclude", keys: [] }).search).toBe("?a=1");
  });

  it("checks SLink eligibility and returns complete URL metadata", () => {
    expect(isSLinkEligibleUrl("https://www.youtube.com/watch?v=abc")).toBe(true);
    expect(isSLinkEligibleUrl("mailto:test@example.com")).toBe(false);
    expect(isSLinkEligibleUrl("https://localhost/path")).toBe(false);

    const info = getUrlInfo("https://www.youtube.com/watch?v=abc&utm_source=campaign#top");
    expect(info).toMatchObject({
      domain: "youtube.com",
      sld: "youtube",
      tld: "com",
      subdomain: "www",
      path: "/watch",
      cleanUrl: "https://www.youtube.com/watch",
      queryEntries: [["v", "abc"], ["utm_source", "campaign"]],
    });
    expect(() => getUrlInfo("invalid")).toThrow();
  });
});
