// iCloud calendar bridge for the to-do app.
// The app calls this with the signed-in user's token; credentials are stored encrypted in public.cal_accounts (own row only).
import { createClient } from "jsr:@supabase/supabase-js@2";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (b: unknown, status = 200) =>
  new Response(JSON.stringify(b), { status, headers: { ...CORS, "Content-Type": "application/json" } });
class UserError extends Error {}

/* ---------- password encryption (key derived from the project's service key, never sent to the browser) ---------- */
async function key() {
  const raw = new TextEncoder().encode("cal-v1:" + (Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || ""));
  const h = await crypto.subtle.digest("SHA-256", raw);
  return crypto.subtle.importKey("raw", h, "AES-GCM", false, ["encrypt", "decrypt"]);
}
const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function enc(t: string) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const c = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await key(), new TextEncoder().encode(t)));
  return b64(iv) + "." + b64(c);
}
async function dec(s: string) {
  const [iv, c] = s.split(".");
  return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, await key(), unb64(c)));
}

/* ---------- CalDAV ---------- */
type Acct = { apple_id: string; pw: string };
async function dav(a: Acct, method: string, url: string, body?: string, headers: Record<string, string> = {}) {
  const r = await fetch(url, {
    method,
    body,
    redirect: "follow",
    headers: {
      Authorization: "Basic " + btoa(unescape(encodeURIComponent(a.apple_id + ":" + a.pw))),
      ...(body ? { "Content-Type": method === "PUT" ? "text/calendar; charset=utf-8" : "application/xml; charset=utf-8" } : {}),
      ...headers,
    },
  });
  const text = await r.text();
  if (r.status === 401) throw new UserError("iCloud 拒絕登入：Apple ID 或 App 專用密碼不對。");
  return { status: r.status, text, headers: r.headers, url: r.url };
}
const decodeXml = (s: string) =>
  s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'").replace(/&#13;/g, "\r").replace(/&#10;/g, "\n").replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d)).replace(/&amp;/g, "&");
const tag = (xml: string, name: string) => {
  const m = xml.match(new RegExp("<(?:[\\w-]+:)?" + name + "\\b[^>]*>([\\s\\S]*?)</(?:[\\w-]+:)?" + name + ">", "i"));
  return m ? m[1] : null;
};
const responses = (xml: string) => xml.match(/<(?:[\w-]+:)?response\b[\s\S]*?<\/(?:[\w-]+:)?response>/gi) || [];
const hrefOf = (x: string | null) => (x ? decodeXml((tag(x, "href") || "").trim()) : "");
const abs = (base: string, h: string) => new URL(h, base).toString();

async function discover(a: Acct) {
  const root = "https://caldav.icloud.com/";
  const p1 = await dav(a, "PROPFIND", root,
    '<d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>', { Depth: "0" });
  const principal = hrefOf(tag(p1.text, "current-user-principal"));
  if (!principal) throw new Error("找不到 iCloud 帳號資訊（" + p1.status + "）");
  const pUrl = abs(p1.url || root, principal);
  const p2 = await dav(a, "PROPFIND", pUrl,
    '<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><c:calendar-home-set/></d:prop></d:propfind>', { Depth: "0" });
  const home = hrefOf(tag(p2.text, "calendar-home-set"));
  if (!home) throw new Error("找不到 iCloud 行事曆位置（" + p2.status + "）");
  const homeUrl = abs(pUrl, home);
  return { homeUrl, calendars: await listCalendars(a, homeUrl) };
}
async function listCalendars(a: Acct, homeUrl: string) {
  const r = await dav(a, "PROPFIND", homeUrl,
    '<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:i="http://apple.com/ns/ical/"><d:prop><d:displayname/><d:resourcetype/><c:supported-calendar-component-set/><i:calendar-color/><d:current-user-privilege-set/></d:prop></d:propfind>',
    { Depth: "1" });
  const out: { url: string; name: string; color: string; readonly: boolean }[] = [];
  for (const x of responses(r.text)) {
    const rt = tag(x, "resourcetype") || "";
    if (!/calendar/i.test(rt)) continue;
    const comps = tag(x, "supported-calendar-component-set") || "";
    if (comps && !/VEVENT/i.test(comps)) continue;
    const priv = tag(x, "current-user-privilege-set") || "";
    out.push({
      url: abs(homeUrl, hrefOf(x)),
      name: decodeXml((tag(x, "displayname") || "行事曆").trim()),
      color: ((tag(x, "calendar-color") || "").trim().slice(0, 7)) || "#7AA2FF",
      readonly: !!priv && !/write/i.test(priv),
    });
  }
  return out;
}

/* ---------- iCalendar ---------- */
function unfold(ics: string) {
  return ics.replace(/\r\n/g, "\n").replace(/\n[ \t]/g, "").split("\n");
}
const unesc = (s: string) => s.replace(/\\n/gi, "\n").replace(/\\,/g, ",").replace(/\\;/g, ";").replace(/\\\\/g, "\\");
const esc = (s: string) => String(s || "").replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/,/g, "\\,").replace(/;/g, "\\;");
function parseWhen(params: string, v: string) {
  if (/VALUE=DATE(?!-)/i.test(params) || /^\d{8}$/.test(v)) {
    return { date: v.slice(0, 4) + "-" + v.slice(4, 6) + "-" + v.slice(6, 8), allDay: true };
  }
  const m = v.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(Z?)$/);
  if (!m) return null;
  const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}`;
  // with server-side expansion times come back in UTC; a floating or TZID time is read as Taiwan time
  return { iso: m[7] ? iso + "Z" : iso + "+08:00", allDay: false };
}
function parseEvents(ics: string) {
  const lines = unfold(ics);
  const evs: Record<string, any>[] = [];
  let cur: Record<string, any> | null = null, depth = 0;
  for (const line of lines) {
    if (line === "BEGIN:VEVENT") { cur = {}; depth = 0; continue; }
    if (!cur) continue;
    if (line.startsWith("BEGIN:")) { depth++; continue; }
    if (line.startsWith("END:")) { if (line === "END:VEVENT" && depth === 0) { evs.push(cur); cur = null; } else depth--; continue; }
    if (depth) continue; // skip VALARM etc.
    const i = line.indexOf(":"); if (i < 0) continue;
    const left = line.slice(0, i), val = line.slice(i + 1);
    const [name, ...ps] = left.split(";"); const params = ps.join(";");
    switch (name.toUpperCase()) {
      case "UID": cur.uid = val; break;
      case "SUMMARY": cur.title = unesc(val); break;
      case "LOCATION": cur.location = unesc(val); break;
      case "DESCRIPTION": cur.note = unesc(val); break;
      case "DTSTART": cur.start = parseWhen(params, val); break;
      case "DTEND": cur.end = parseWhen(params, val); break;
      case "DURATION": cur.duration = val; break;
      case "RRULE": cur.rrule = val; break;
      case "RECURRENCE-ID": cur.recurrenceId = val; break;
      case "STATUS": cur.status = val; break;
    }
  }
  return evs;
}
function durMs(d: string) {
  const m = d.match(/P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?/);
  if (!m) return 0;
  return ((+m[1] || 0) * 7 * 86400 + (+m[2] || 0) * 86400 + (+m[3] || 0) * 3600 + (+m[4] || 0) * 60 + (+m[5] || 0)) * 1000;
}
const icsUtc = (iso: string) => new Date(iso).toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
const icsDate = (d: string) => d.replace(/-/g, "");
const addDay = (d: string, n: number) => { const t = new Date(d + "T00:00:00Z"); t.setUTCDate(t.getUTCDate() + n); return t.toISOString().slice(0, 10); };
function buildIcs(uid: string, e: any) {
  const L = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//xinjia//my-todo//ZH", "CALSCALE:GREGORIAN", "BEGIN:VEVENT",
    "UID:" + uid, "DTSTAMP:" + icsUtc(new Date().toISOString())];
  if (e.allDay) {
    const s = String(e.start).slice(0, 10), en = e.end ? String(e.end).slice(0, 10) : s;
    L.push("DTSTART;VALUE=DATE:" + icsDate(s), "DTEND;VALUE=DATE:" + icsDate(addDay(en, en > s ? 0 : 1)));
  } else {
    L.push("DTSTART:" + icsUtc(e.start), "DTEND:" + icsUtc(e.end || new Date(new Date(e.start).getTime() + 3600e3).toISOString()));
  }
  L.push("SUMMARY:" + esc(e.title || "（沒有標題）"));
  if (e.location) L.push("LOCATION:" + esc(e.location));
  if (e.note) L.push("DESCRIPTION:" + esc(e.note));
  L.push("END:VEVENT", "END:VCALENDAR");
  return L.map((l) => { // fold long lines at 74 octets-ish (by characters is fine for iCloud)
    const out: string[] = []; let s = l; while (s.length > 70) { out.push(s.slice(0, 70)); s = " " + s.slice(70); } out.push(s); return out.join("\r\n");
  }).join("\r\n") + "\r\n";
}

async function listEvents(a: Acct, cals: any[], from: string, to: string) {
  const s = icsUtc(from), e = icsUtc(to);
  const body = `<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><d:getetag/><c:calendar-data><c:expand start="${s}" end="${e}"/></c:calendar-data></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:time-range start="${s}" end="${e}"/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>`;
  const all: any[] = [];
  await Promise.all(cals.map(async (cal) => {
    const r = await dav(a, "REPORT", cal.url, body, { Depth: "1" });
    if (r.status >= 400) return;
    for (const x of responses(r.text)) {
      const data = tag(x, "calendar-data"); if (!data) continue;
      const href = abs(cal.url, hrefOf(x)), etag = decodeXml((tag(x, "getetag") || "").trim());
      const evs = parseEvents(decodeXml(data));
      const recurring = evs.some((v) => v.rrule || v.recurrenceId) || evs.length > 1;
      for (const v of evs) {
        if (!v.start || v.status === "CANCELLED") continue;
        let start: string, end: string;
        if (v.start.allDay) {
          start = v.start.date;
          end = v.end && v.end.allDay ? addDay(v.end.date, -1) : start; // DTEND is exclusive
          if (end < start) end = start;
        } else {
          start = new Date(v.start.iso).toISOString();
          end = v.end && !v.end.allDay ? new Date(v.end.iso).toISOString()
            : new Date(new Date(v.start.iso).getTime() + (v.duration ? durMs(v.duration) : 3600e3)).toISOString();
        }
        all.push({
          id: href + "#" + (v.recurrenceId || start), href, etag, uid: v.uid, cal: cal.url, calName: cal.name, color: cal.color,
          title: v.title || "（沒有標題）", start, end, allDay: !!v.start.allDay, location: v.location || "", note: v.note || "",
          recurring, readonly: !!cal.readonly,
        });
      }
    }
  }));
  all.sort((x, y) => (x.start < y.start ? -1 : x.start > y.start ? 1 : 0));
  return all;
}

/* ---------- handler ---------- */
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  try {
    const auth = req.headers.get("Authorization") || "";
    const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: auth } } });
    const { data: u } = await sb.auth.getUser();
    if (!u?.user) return json({ error: "請重新登入" }, 401);
    const body = await req.json().catch(() => ({}));
    const act = body.action;
    const row = async () => (await sb.from("cal_accounts").select("*").maybeSingle()).data;
    const acct = async () => {
      const r = await row(); if (!r) throw new UserError("還沒連接 iCloud 日曆");
      return { r, a: { apple_id: r.apple_id, pw: await dec(r.pw_enc) } as Acct };
    };
    const visible = (r: any) => (r.calendars || []).filter((c: any) => !c.hidden);

    if (act === "status") {
      const r = await row();
      return json(r ? { connected: true, appleId: r.apple_id, calendars: r.calendars, defaultCal: r.default_cal } : { connected: false });
    }
    if (act === "connect") {
      const appleId = String(body.appleId || "").trim(), pw = String(body.password || "").replace(/\s+/g, "");
      if (!appleId || !pw) throw new UserError("Apple ID 和 App 專用密碼都要填");
      const a = { apple_id: appleId, pw };
      const { homeUrl, calendars } = await discover(a);
      if (!calendars.length) throw new UserError("連上了，但這個 iCloud 帳號裡沒有行事曆");
      const def = (calendars.find((c) => !c.readonly) || calendars[0]).url;
      const { error } = await sb.from("cal_accounts").upsert({
        user_id: u.user.id, apple_id: appleId, pw_enc: await enc(pw), home_url: homeUrl, calendars, default_cal: def, updated_at: new Date().toISOString(),
      });
      if (error) throw error;
      return json({ connected: true, appleId, calendars, defaultCal: def });
    }
    if (act === "settings") {
      const r = await row(); if (!r) throw new UserError("還沒連接 iCloud 日曆");
      const patch: any = { updated_at: new Date().toISOString() };
      if (body.defaultCal) patch.default_cal = body.defaultCal;
      if (Array.isArray(body.hidden)) patch.calendars = (r.calendars || []).map((c: any) => ({ ...c, hidden: body.hidden.includes(c.url) }));
      const { error } = await sb.from("cal_accounts").update(patch).eq("user_id", u.user.id); if (error) throw error;
      return json({ ok: true });
    }
    if (act === "refreshCalendars") {
      const { r, a } = await acct();
      const fresh = await listCalendars(a, r.home_url);
      const hidden = new Set((r.calendars || []).filter((c: any) => c.hidden).map((c: any) => c.url));
      const calendars = fresh.map((c) => ({ ...c, hidden: hidden.has(c.url) }));
      await sb.from("cal_accounts").update({ calendars, updated_at: new Date().toISOString() }).eq("user_id", u.user.id);
      return json({ calendars });
    }
    if (act === "disconnect") {
      await sb.from("cal_accounts").delete().eq("user_id", u.user.id);
      return json({ connected: false });
    }
    if (act === "list") {
      const { r, a } = await acct();
      const events = await listEvents(a, visible(r), body.from, body.to);
      return json({ events });
    }
    if (act === "create") {
      const { r, a } = await acct();
      const cal = (r.calendars || []).find((c: any) => c.url === (body.cal || r.default_cal)) || r.calendars[0];
      const uid = crypto.randomUUID().toUpperCase();
      const url = cal.url.replace(/\/?$/, "/") + uid + ".ics";
      const p = await dav(a, "PUT", url, buildIcs(uid, body.event), { "If-None-Match": "*" });
      if (p.status >= 300) throw new Error("新增失敗（" + p.status + "）");
      return json({ ok: true, href: url });
    }
    if (act === "update" || act === "delete") {
      const { a } = await acct();
      const href = String(body.href || "");
      if (!/^https:\/\/[\w.-]*icloud\.com(:\d+)?\//.test(href)) throw new UserError("找不到這個行程");
      if (act === "delete") {
        const d = await dav(a, "DELETE", href, undefined, body.etag ? { "If-Match": body.etag } : {});
        if (d.status === 412) throw new UserError("這個行程剛剛在別的地方被改過，請重新整理再試");
        if (d.status >= 300 && d.status !== 404) throw new Error("刪除失敗（" + d.status + "）");
        return json({ ok: true });
      }
      const g = await dav(a, "GET", href);
      if (g.status >= 300) throw new UserError("找不到這個行程，可能已經被刪除");
      if (/RRULE|RECURRENCE-ID/.test(g.text)) throw new UserError("重複的行程請在 iPhone 日曆裡修改");
      const uid = (unfold(g.text).find((l) => l.startsWith("UID:")) || "UID:" + crypto.randomUUID()).slice(4);
      const p = await dav(a, "PUT", href, buildIcs(uid, body.event), body.etag ? { "If-Match": body.etag } : {});
      if (p.status === 412) throw new UserError("這個行程剛剛在別的地方被改過，請重新整理再試");
      if (p.status >= 300) throw new Error("儲存失敗（" + p.status + "）");
      return json({ ok: true });
    }
    return json({ error: "unknown action" }, 400);
  } catch (e) {
    const msg = e instanceof UserError ? e.message : "日曆連線失敗：" + ((e as Error)?.message || String(e));
    console.error(e);
    return json({ error: msg }, e instanceof UserError ? 400 : 500);
  }
});
