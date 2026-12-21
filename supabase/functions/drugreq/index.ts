// ระบบเบิกยาห้องยา — Backend: Supabase Edge Function + Postgres
// Design & Developed by ภก.วทัญญู โตเจริญนิรัติศัย
// ใช้บัญชีพนักงานชุดเดียวกับระบบเบิกพัสดุห้องยา (docs coll='staff') แต่สิทธิ์แยกในตาราง fs_roles
// วิธีคิดยอด: เบิกตามยอดจ่ายจาก Centrix + เกณฑ์เศษ 60% ของหน่วยคลัง + ยอดยกไป (fs_carry)
// POST text/plain JSON {a:'action', token, ...}
import postgres from 'npm:postgres@3.4.4';

const sql = postgres(Deno.env.get('SUPABASE_DB_URL')!, { max: 3, prepare: false, idle_timeout: 20 });

const DEFAULT_PW = '12345678';
const TOKEN_MS = 12 * 3600 * 1000;
const RANK: Record<string, number> = { user: 1, pharm: 2, admin: 3 };
const ROUND_UP = 0.6; // เศษ >= 60% ของหน่วยคลัง ปัดขึ้น

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': '*',
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
};
const out = (o: unknown) =>
  new Response(JSON.stringify(o), { headers: { ...CORS, 'Content-Type': 'application/json; charset=utf-8' } });

class E extends Error {}
const fail = (code: string): never => { throw new E(code); };

// ---------- crypto / auth (เข้ากันได้กับระบบเบิกพัสดุ) ----------
const enc = new TextEncoder();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const sha = async (s: string) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
let KEY: CryptoKey | null = null;
async function sign(s: string) {
  if (!KEY) {
    const r = await sql`select v from kv where k='SECRET'`;
    KEY = await crypto.subtle.importKey('raw', enc.encode('fs|' + r[0].v), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  }
  return hex(await crypto.subtle.sign('HMAC', KEY, enc.encode(s)));
}
async function getStaff(id: string) {
  const r = await sql`select data from docs where coll='staff' and id=${id}`;
  return r.length ? r[0].data : null;
}
async function roleOf(id: string) {
  const r = await sql`select role from fs_roles where emp_id=${id}`;
  return r.length && RANK[r[0].role] ? r[0].role as string : null; // ใช้ได้เฉพาะคนที่ได้รับสิทธิ์ใน fs_roles
}
async function mkToken(id: string, st: any) {
  const ts = Date.now();
  return ts + '.' + id + '.' + (await sign(ts + '|' + id + '|' + (st.passHash || 'default')));
}
const pubUser = (id: string, st: any, role: string) => ({
  id, first: st.first || '', last: st.last || '', role, mustChange: !st.passHash,
});
async function auth(token: string) {
  const t = String(token || '').split('.');
  if (t.length !== 3) return null;
  if (Date.now() - Number(t[0]) > TOKEN_MS) return null;
  const st = await getStaff(t[1]);
  if (!st) return null;
  if ((await sign(t[0] + '|' + t[1] + '|' + (st.passHash || 'default'))) !== t[2]) return null;
  const role = await roleOf(t[1]);
  if (!role) return null;
  return { id: t[1], st, role, name: `${st.first || ''} ${st.last || ''}`.trim() || t[1] };
}
type Me = NonNullable<Awaited<ReturnType<typeof auth>>>;
const need = (me: Me, r: string) => { if (RANK[me.role] < RANK[r]) fail('forbidden'); };

async function login(req: any) {
  const id = String(req.id || '').replace(/\D/g, ''), h = String(req.h || '');
  const now = Date.now();
  const f = await sql`select n, until_ms from fails where id=${id}`;
  if (f.length && Number(f[0].until_ms) > now && f[0].n >= 8) return { ok: false, code: 'locked' };
  const st = await getStaff(id);
  let good = false;
  if (st) good = st.passHash ? st.passHash === h : h === (await sha('ch9sup|' + id + '|' + DEFAULT_PW));
  if (!good) {
    const n = f.length && Number(f[0].until_ms) > now ? f[0].n + 1 : 1;
    await sql`insert into fails(id,n,until_ms) values (${id},${n},${now + 600000})
              on conflict (id) do update set n=excluded.n, until_ms=excluded.until_ms`;
    return { ok: false, code: st ? 'bad_pw' : 'no_user' };
  }
  if (f.length) await sql`delete from fails where id=${id}`;
  const role = await roleOf(id);
  if (!role) return { ok: false, code: 'no_access' };
  return { ok: true, token: await mkToken(id, st), user: pubUser(id, st, role) };
}

async function changePw(me: Me, req: any) {
  const h = String(req.h || '');
  if (!/^[0-9a-f]{64}$/.test(h)) fail('bad_request');
  return await sql.begin(async (q: any) => {
    await q`select pg_advisory_xact_lock(90210)`; // lock เดียวกับระบบเบิกพัสดุ
    const r = await q`select data from docs where coll='staff' and id=${me.id}`;
    const st = r[0].data;
    st.passHash = h; st.pwChangedAt = Date.now();
    await q`update docs set data=${JSON.stringify(st)}::text::jsonb, ver=${Date.now()} where coll='staff' and id=${me.id}`;
    await q`insert into colver(coll,ver) values ('staff',1) on conflict (coll) do update set ver = colver.ver + 1`;
    return { ok: true, token: await mkToken(me.id, st), user: pubUser(me.id, st, me.role) };
  });
}

const log = (q: any, me: Me, action: string, detail: unknown) =>
  q`insert into fs_log(emp_id, action, detail) values (${me.id}, ${action}, ${JSON.stringify(detail)}::text::jsonb)`;

// ---------- สูตรยอดเบิก ----------
// total = ยอดยกมา + ยอดจ่าย − เบิกฉุกเฉิน + ส่งคืน (หน่วยจ่าย), pack = หน่วยจ่ายต่อ 1 หน่วยคลัง
// เบิกเป็นจำนวนเต็มหน่วยคลัง และปัดขึ้น 1 เมื่อเศษ >= 60% ของหน่วยคลัง
function requisition(total: number, pack: number) {
  if (!(total > 0)) return 0;
  const p = pack > 0 ? pack : 1;
  const n = Math.floor(total / p + 1e-9);
  const r = total - n * p;
  return n + (r >= ROUND_UP * p - 1e-9 ? 1 : 0);
}
const num = (v: unknown) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
const code = (v: unknown) => String(v ?? '').trim().toUpperCase();
const dateOrNull = (v: unknown) => (/^\d{4}-\d{2}-\d{2}$/.test(String(v || '')) ? String(v) : null);
const ymd = (d: unknown) => (d ? new Date(d as string).toISOString().slice(0, 10) : null);

// ---------- อ่านข้อมูล ----------
async function boot(me: Me, req: any) {
  const rooms = await sql`select code, name, sort, active, centrix_store from fs_rooms order by sort, code`;
  const since = req.since ? new Date(Number(req.since)) : null;
  const drugs = since
    ? await sql`select code, ps_code, name, pack::float8 pack, unit, uom, cat, supplier, buy, active, skip_req, is_new, extract(epoch from updated_at)*1000 as u from fs_drugs where updated_at > ${since}`
    : await sql`select code, ps_code, name, pack::float8 pack, unit, uom, cat, supplier, buy, active, skip_req, is_new, extract(epoch from updated_at)*1000 as u from fs_drugs`;
  const cnt = await sql`select count(*)::int n from fs_drugs`;
  const names: Record<string, string> = {};
  for (const s of await sql`select id, coalesce(data->>'first','') || ' ' || coalesce(data->>'last','') n from docs where coll='staff'`) names[s.id] = s.n.trim();
  return { ok: true, user: pubUser(me.id, me.st, me.role), rooms, drugs, drugCount: cnt[0].n, full: !since, names };
}

async function roomData(_me: Me, req: any) {
  const room = String(req.room || '');
  const carry = await sql`select code, qty::float8 qty, updated_at from fs_carry where room=${room} and qty <> 0`;
  const moves = await sql`select id, code, kind, qty::float8 qty, note, created_by, created_at from fs_moves where room=${room} and round_id is null order by created_at desc`;
  const rounds = await sql`
    select r.id, r.room, r.period_start, r.period_end, r.req_date, r.status, r.note, r.created_by, r.created_at,
           r.approved_by, r.approved_at, r.received_by, r.received_at, r.usage_file, r.kind,
           (select count(*)::int from fs_round_lines l where l.round_id=r.id and coalesce(l.adjust,l.suggest) > 0) as n_items
    from fs_rounds r where r.room=${room} order by r.created_at desc limit ${Math.min(num(req.limit) || 30, 200)}`;
  const periods = await sql`select period_start, period_end, count(*)::int n, bool_or(round_id is not null) as has_round
                            from fs_usage where room=${room} group by 1,2 order by period_end desc limit 12`;
  return { ok: true, carry, moves, rounds, periods };
}

// ยอดใช้ย้อนหลังของห้อง: n งวดล่าสุดที่จบก่อนวันที่ before (ไม่รวมงวด exclude)
async function history(room: string, before: string | null, n: number, exclude: [string, string] | null) {
  // เลือกสัปดาห์ที่เริ่มวันเดียวกับรอบนี้ก่อน (รอบจันทร์/พฤหัสช่วงไม่ตรงกัน) ถ้าไม่มีค่อยใช้ทุกช่วง
  const pick = (sameDow: boolean) => sql`
    select period_start, period_end from fs_usage
    where room=${room} ${before ? sql`and period_end < ${before}` : sql``}
      ${exclude ? sql`and not (period_start=${exclude[0]} and period_end=${exclude[1]})` : sql``}
      ${sameDow && before ? sql`and extract(dow from period_start) = extract(dow from ${before}::date)` : sql``}
    group by 1,2 order by period_end desc limit ${n}`;
  let periods = await pick(true);
  if (!periods.length) periods = await pick(false);
  if (!periods.length) return { periods: [], rows: [] };
  const ps = periods.map((p: any) => ymd(p.period_start)), pe = periods.map((p: any) => ymd(p.period_end));
  const rows = await sql`
    select period_start, period_end, code, qty::float8 qty from fs_usage
    where room=${room} and (period_start, period_end) in (select unnest(${ps}::date[]), unnest(${pe}::date[]))`;
  return { periods: periods.reverse(), rows };
}

async function getRound(_me: Me, req: any) {
  const id = num(req.id);
  const r = await sql`select * from fs_rounds where id=${id}`;
  if (!r.length) fail('not_found');
  const lines = await sql`select l.code, l.bf::float8 bf, l.emerg::float8 emerg, l.ret::float8 ret, l.usage::float8 usage,
                          l.suggest::float8 suggest, l.adjust::float8 adjust, l.cf::float8 cf, l.issued::float8 issued,
                          f.min_qty::float8 smin, f.qty::float8 smax, b.qty::float8 sbal
                          from fs_round_lines l
                          left join fs_fixed f on f.room=${r[0].room} and f.code=l.code
                          left join fs_balance b on b.room=${r[0].room} and b.code=l.code
                          where l.round_id=${id}`;
  const moves = await sql`select id, code, kind, qty::float8 qty, note, created_by, created_at from fs_moves where round_id=${id} order by created_at`;
  const rd = r[0], ps = ymd(rd.period_start), pe = ymd(rd.period_end);
  const hist = await history(rd.room, ps, 3, ps && pe ? [ps, pe] : null);
  // เบิกครั้งก่อนของแต่ละรายการ (รอบที่อนุมัติแล้วล่าสุดก่อนรอบนี้ ห้องเดียวกัน)
  const prev = await sql`select distinct on (l.code) l.code, r.id round_id, r.req_date,
                           coalesce(l.adjust, l.suggest)::float8 qty, l.issued::float8 issued
                         from fs_round_lines l join fs_rounds r on r.id=l.round_id
                         where r.room=${rd.room} and r.id < ${id} and r.status in ('approved','received')
                           and l.code in (select code from fs_round_lines where round_id=${id})
                           and (coalesce(l.adjust, l.suggest) > 0 or l.issued is not null)
                         order by l.code, r.id desc`;
  // ยาในไฟล์ยอดจ่ายที่เป็นรายการสั่งซื้อนอกรอบ (By case) — แสดงให้เห็นเฉย ๆ ไม่ได้เบิกในรอบนี้
  const bycase = ps && pe ? await sql`select u.code, u.qty::float8 qty from fs_usage u join fs_drugs d on d.code=u.code
                                      where u.room=${rd.room} and u.period_start=${ps} and u.period_end=${pe} and d.skip_req
                                        and not exists (select 1 from fs_round_lines l where l.round_id=${id} and l.code=u.code)` : [];
  return { ok: true, round: rd, lines, moves, hist, prev, bycase };
}

async function staffList(me: Me) {
  need(me, 'admin');
  const rows = await sql`select d.id, d.data->>'first' first, d.data->>'last' last, coalesce(r.role,'none') role
                         from docs d left join fs_roles r on r.emp_id=d.id where d.coll='staff' order by d.id`;
  return { ok: true, staff: rows };
}

async function usageReport(_me: Me, req: any) {
  const room = String(req.room || ''), n = Math.min(Math.max(num(req.n) || 8, 1), 26);
  return { ok: true, ...(await history(room, null, n, null)) };
}

// ---------- ยอดใช้รายสัปดาห์ ----------
function cleanUsage(usageIn: any) {
  const usage = new Map<string, number>();
  for (const k of Object.keys(usageIn || {})) {
    const c = code(k), v = num(usageIn[k]);
    if (c) usage.set(c, (usage.get(c) || 0) + v);
  }
  return usage;
}
async function saveUsage(q: any, room: string, ps: string, pe: string, usage: Map<string, number>, roundId: number | null) {
  await q`delete from fs_usage where room=${room} and period_start=${ps} and period_end=${pe}`;
  const rows = [...usage].map(([c, v]) => ({ room, period_start: ps, period_end: pe, code: c, qty: v, round_id: roundId }));
  for (let i = 0; i < rows.length; i += 1000) {
    await q`insert into fs_usage ${q(rows.slice(i, i + 1000), 'room', 'period_start', 'period_end', 'code', 'qty', 'round_id')}`;
  }
}
async function importUsage(me: Me, req: any) {
  need(me, 'pharm');
  const room = String(req.room || ''), ps = dateOrNull(req.period_start), pe = dateOrNull(req.period_end);
  if (!ps || !pe) fail('bad_period');
  return await sql.begin(async (q: any) => {
    const rm = await q`select 1 from fs_rooms where code=${room}`;
    if (!rm.length) fail('bad_room');
    const used = await q`select round_id from fs_usage where room=${room} and period_start=${ps} and period_end=${pe} and round_id is not null limit 1`;
    if (used.length) fail('period_has_round:' + used[0].round_id);
    const usage = cleanUsage(req.usage);
    await saveUoms(q, req.uoms);
    await saveCats(q, req.cats);
    await saveUsage(q, room, ps!, pe!, usage, null);
    await log(q, me, 'importUsage', { room, ps, pe, n: usage.size });
    return { ok: true, n: usage.size };
  });
}
async function deleteUsage(me: Me, req: any) {
  need(me, 'admin');
  const room = String(req.room || ''), ps = dateOrNull(req.period_start), pe = dateOrNull(req.period_end);
  const r = await sql`delete from fs_usage where room=${room} and period_start=${ps} and period_end=${pe} and round_id is null`;
  return { ok: true, n: r.count };
}

// ---------- รอบเบิก ----------
async function saveUoms(q: any, uoms: unknown) {
  if (!uoms || typeof uoms !== 'object') return;
  const rows = Object.entries(uoms as Record<string, unknown>).map(([c, u]) => ({ code: code(c), uom: String(u ?? '').trim().slice(0, 40) })).filter(r => r.code && r.uom);
  for (let i = 0; i < rows.length; i += 1000)
    await q`update fs_drugs d set uom=v.uom, updated_at=now() from (select * from json_to_recordset(${JSON.stringify(rows.slice(i, i + 1000))}::text::json) as x(code text, uom text)) v
            where d.code=v.code and d.uom is distinct from v.uom`; // updated_at ขยับด้วยเพื่อให้ cache หน้าเว็บรับค่าใหม่;
}
// หมวดใบเบิกจากไฟล์ Centrix: {code: 'supply'|'liquid'|'tablet'}
async function saveCats(q: any, cats: unknown) {
  if (!cats || typeof cats !== 'object') return;
  const ok = new Set(['supply', 'liquid', 'tablet']);
  const rows = Object.entries(cats as Record<string, unknown>).map(([c, v]) => ({ code: code(c), cat: String(v ?? '') })).filter(r => r.code && ok.has(r.cat));
  for (let i = 0; i < rows.length; i += 1000)
    await q`update fs_drugs d set cat=v.cat, updated_at=now() from (select * from json_to_recordset(${JSON.stringify(rows.slice(i, i + 1000))}::text::json) as x(code text, cat text)) v
            where d.code=v.code and d.cat is distinct from v.cat`;
}
// หมวดใบเบิก: รหัสตำแหน่งที่ 5 = T ยาเม็ด, I/L/C/D = ยาฉีด/ยาน้ำ/ยาครีม/น้ำเกลือ นอกนั้นเวชภัณฑ์
function guessCat(c: string) {
  const a = c.charAt(3), b = c.charAt(4);
  if ('LOS'.includes(a) && a && b === 'T') return 'tablet';
  if ('LOS'.includes(a) && a && 'ILCD'.includes(b) && b) return 'liquid';
  return 'supply';
}
// ชนิดรอบ = หมวดที่เบิก: 'all' | 'supply+liquid' | 'tablet' ... (ค่าเก่า mon = supply+liquid, thu = tablet)
const ALLCATS = ['supply', 'liquid', 'tablet'];
const kindCats = (k: string) => !k || k === 'all' ? ALLCATS : k === 'mon' ? ['supply', 'liquid'] : k === 'thu' ? ['tablet'] : String(k).split('+');
const inKind = (kind: string, cat: string) => kindCats(kind).includes(cat);
const kindsOverlap = (a: string, b: string) => kindCats(a).some(x => kindCats(b).includes(x));
function normKind(v: unknown) {
  const set = new Set(kindCats(String(v || '')).filter(x => ALLCATS.includes(x)));
  if (!set.size) fail('no_kind');
  const a = ALLCATS.filter(x => set.has(x));
  return a.length === ALLCATS.length ? 'all' : a.join('+');
}
async function createRound(me: Me, req: any) {
  need(me, 'pharm');
  const room = String(req.room || '');
  const ps = dateOrNull(req.period_start), pe = dateOrNull(req.period_end);
  return await sql.begin(async (q: any) => {
    await q`select pg_advisory_xact_lock(hashtext('fs_room_' || ${room}))`;
    const rm = await q`select code from fs_rooms where code=${room} and active`;
    if (!rm.length) fail('bad_room');
    const kind = normKind(req.kind);
    // รอบคนละหมวดเปิดพร้อมกันได้ แต่หมวดซ้อนกันเปิดซ้ำไม่ได้
    const open = (await q`select id, kind from fs_rounds where room=${room} and status='submitted'`).filter((o: any) => kindsOverlap(o.kind, kind));
    if (open.length) fail('open_round:' + open[0].id);
    let usageTaken = false;
    if (ps && pe) {
      const dup = await q`select r.id, r.kind from fs_usage u join fs_rounds r on r.id=u.round_id
                          where u.room=${room} and u.period_start=${ps} and u.period_end=${pe} and r.status <> 'cancelled' limit 1`;
      if (dup.length && kindsOverlap(dup[0].kind, kind)) fail('period_has_round:' + dup[0].id);
      usageTaken = dup.length > 0; // ช่วงนี้อีกชนิดเก็บยอดใช้ไว้แล้ว ไม่ต้องเขียนทับ
    }

    await saveUoms(q, req.uoms);
    await saveCats(q, req.cats);
    const drugs = new Map<string, number>(), skip = new Set<string>(), bycase = new Set<string>();
    for (const d of await q`select code, pack::float8 pack, skip_req, cat from fs_drugs`) {
      drugs.set(d.code, d.pack > 0 ? d.pack : 1);
      if (d.skip_req) bycase.add(d.code);
      if (d.skip_req || !inKind(kind, d.cat || guessCat(d.code))) skip.add(d.code);
    }
    const carry = new Map<string, number>();
    for (const r of await q`select code, qty::float8 qty from fs_carry where room=${room} and qty <> 0`) carry.set(r.code, r.qty);
    const moves = (await q`select id, code, kind, qty::float8 qty from fs_moves where room=${room} and round_id is null`).filter((m: any) => !skip.has(m.code));
    const em = new Map<string, number>(), rt = new Map<string, number>();
    for (const m of moves) {
      const t = m.kind === 'emerg' ? em : rt;
      t.set(m.code, (t.get(m.code) || 0) + m.qty);
    }
    const all = cleanUsage(req.usage), usage = new Map<string, number>(), unknown: string[] = [];
    for (const [c, v] of all) { if (drugs.has(c)) usage.set(c, v); else unknown.push(c); }
    const codes = new Set<string>([...usage.keys(), ...carry.keys(), ...em.keys(), ...rt.keys()].filter(c => !skip.has(c)));
    const skipped = [...usage.keys()].filter(c => bycase.has(c));
    const other = [...usage.keys()].filter(c => skip.has(c) && !bycase.has(c)).length; // ยาหมวดของอีกรอบ

    const r = await q`insert into fs_rounds(room, period_start, period_end, req_date, note, usage_file, created_by, kind)
      values (${room}, ${ps}, ${pe}, coalesce(${dateOrNull(req.req_date)}::date, (now() at time zone 'Asia/Bangkok')::date),
              ${req.note || null}, ${req.file || null}, ${me.id}, ${kind})
      returning id`;
    const id = r[0].id;
    const lines = [];
    for (const c of codes) {
      const bf = carry.get(c) || 0, e = em.get(c) || 0, t = rt.get(c) || 0, L = usage.get(c) || 0;
      lines.push({ round_id: id, code: c, fixed: 0, bf, emerg: e, ret: t, usage: L, suggest: requisition(bf + L - e + t, drugs.get(c)!) });
    }
    for (let i = 0; i < lines.length; i += 1000) {
      await q`insert into fs_round_lines ${q(lines.slice(i, i + 1000), 'round_id', 'code', 'fixed', 'bf', 'emerg', 'ret', 'usage', 'suggest')}`;
    }
    if (moves.length) await q`update fs_moves set round_id=${id} where id in ${q(moves.map((m: any) => m.id))}`;
    if (ps && pe && !usageTaken) await saveUsage(q, room, ps, pe, all, id);
    await log(q, me, 'createRound', { id, room, kind, lines: lines.length, unknown: unknown.length, skipped: skipped.length, other });
    return { ok: true, id, kind, lines: lines.length, unknown, skipped, other };
  });
}

async function lockRound(q: any, id: number) {
  const r = await q`select * from fs_rounds where id=${id} for update`;
  if (!r.length) fail('not_found');
  return r[0];
}

async function saveAdjust(me: Me, req: any) {
  need(me, 'pharm');
  const id = num(req.id), ch = req.changes || {};
  return await sql.begin(async (q: any) => {
    const r = await lockRound(q, id);
    if (r.status !== 'submitted') fail('bad_status');
    let n = 0;
    for (const k of Object.keys(ch)) {
      const v = ch[k] === null || ch[k] === '' ? null : Math.max(0, Math.round(num(ch[k])));
      const u = await q`update fs_round_lines set adjust=${v} where round_id=${id} and code=${code(k)}`;
      n += u.count;
    }
    // ยาที่ไม่อยู่ในรอบ แต่อยากเบิกเพิ่ม
    for (const a of req.add || []) {
      const c = code(a.code), v = Math.max(0, Math.round(num(a.qty)));
      const d = await q`select 1 from fs_drugs where code=${c}`;
      if (!d.length) fail('unknown_drug:' + c);
      await q`insert into fs_round_lines(round_id, code, fixed, bf, suggest, adjust)
              values (${id}, ${c}, 0, coalesce((select qty from fs_carry where room=${r.room} and code=${c}),0), 0, ${v})
              on conflict (round_id, code) do update set adjust=excluded.adjust`;
      n++;
    }
    if (n) await log(q, me, 'adjust', { id, n });
    return { ok: true, n };
  });
}

async function approve(me: Me, req: any) {
  need(me, 'pharm');
  const id = num(req.id);
  return await sql.begin(async (q: any) => {
    const r = await lockRound(q, id);
    if (r.status !== 'submitted') fail('bad_status');
    // ยอดยกไป = (ยกมา + จ่าย − ฉุกเฉิน + คืน) − เบิก × หน่วยจ่ายต่อหน่วยคลัง (ติดลบ = เบิกเกิน หักรอบหน้า)
    await q`update fs_round_lines l set cf = l.bf + l.usage - l.emerg + l.ret - coalesce(l.adjust, l.suggest) * coalesce(nullif(d.pack,0),1)
            from fs_drugs d where d.code=l.code and l.round_id=${id}`;
    await q`insert into fs_carry(room, code, qty, updated_at)
            select ${r.room}, l.code, l.cf, now() from fs_round_lines l join fs_drugs d on d.code=l.code where l.round_id=${id} and not d.skip_req
            on conflict (room, code) do update set qty=excluded.qty, updated_at=now()`;
    await q`update fs_rounds set status='approved', approved_by=${me.id}, approved_at=now() where id=${id}`;
    await log(q, me, 'approve', { id });
    return { ok: true };
  });
}

// บันทึกยอดที่คลังจ่ายจริง (หน่วยห้องยา) หลังอนุมัติ — {code: qty|null} · ไม่กระทบยอดยกไป
async function setIssued(me: Me, req: any) {
  need(me, 'pharm');
  const id = num(req.id), ch = req.changes || {};
  return await sql.begin(async (q: any) => {
    const r = await lockRound(q, id);
    if (r.status !== 'approved' && r.status !== 'received') fail('bad_status');
    let n = 0;
    for (const k of Object.keys(ch)) {
      const v = ch[k] === null || ch[k] === '' ? null : Math.max(0, num(ch[k]));
      const u = await q`update fs_round_lines set issued=${v} where round_id=${id} and code=${code(k)}`;
      n += u.count;
    }
    if (n) await log(q, me, 'setIssued', { id, n });
    return { ok: true, n };
  });
}
// แก้จำนวนหน่วยห้องยาต่อ 1 หน่วยคลัง (pack) จากหน้าตรวจ — บันทึกถาวรในรายการยา และคำนวณยอดเบิกใหม่ในรอบที่ยังรอตรวจ
async function setPack(me: Me, req: any) {
  need(me, 'pharm');
  const c = code(req.code), p = num(req.pack);
  if (!c || !(p > 0) || p > 1e6) fail('bad_request');
  return await sql.begin(async (q: any) => {
    const d = await q`select pack::float8 pack, unit from fs_drugs where code=${c} for update`;
    if (!d.length) fail('unknown_drug:' + c);
    const unit = req.unit !== undefined && String(req.unit).trim() ? String(req.unit).trim().slice(0, 40) : d[0].unit;
    await q`update fs_drugs set pack=${p}, unit=${unit}, is_new=false, updated_at=now() where code=${c}`;
    const ls = await q`select l.round_id, l.bf::float8 bf, l.usage::float8 usage, l.emerg::float8 emerg, l.ret::float8 ret
                       from fs_round_lines l join fs_rounds r on r.id=l.round_id where r.status='submitted' and l.code=${c}`;
    for (const l of ls)
      await q`update fs_round_lines set suggest=${requisition(l.bf + l.usage - l.emerg + l.ret, p)}, adjust=null where round_id=${l.round_id} and code=${c}`;
    await log(q, me, 'setPack', { code: c, from: d[0].pack, to: p, unit, rounds: ls.length });
    return { ok: true, rounds: ls.length };
  });
}
// สลับยา 1 ตัว: เบิกตามรอบ <-> เบิกนอกรอบ/สั่งซื้อ (By case) จากหน้าตรวจ — มีผลทุกห้อง
// ไปนอกรอบ: ตัดออกจากรอบที่รอตรวจ + ล้างยอดยกมา · กลับมาตามรอบ: เพิ่มเข้ารอบที่รอตรวจ คำนวณจากยอดจ่ายช่วงของรอบนั้น
async function setReqMode(me: Me, req: any) {
  need(me, 'pharm');
  const c = code(req.code), off = !!req.bycase;
  return await sql.begin(async (q: any) => {
    const d = await q`select pack::float8 pack, cat, skip_req from fs_drugs where code=${c} for update`;
    if (!d.length) fail('unknown_drug:' + c);
    await q`update fs_drugs set skip_req=${off}, updated_at=now() where code=${c}`;
    let n = 0;
    if (off) {
      n = (await q`delete from fs_round_lines l using fs_rounds r where l.round_id=r.id and r.status='submitted' and l.code=${c}`).count;
      await q`delete from fs_carry where code=${c}`;
    } else {
      const pack = d[0].pack > 0 ? d[0].pack : 1, cat = d[0].cat || guessCat(c);
      const rs = await q`select r.id, r.room, r.kind, coalesce(u.qty, 0)::float8 usage, coalesce(cr.qty, 0)::float8 bf
                         from fs_rounds r
                         left join fs_usage u on u.room=r.room and u.period_start=r.period_start and u.period_end=r.period_end and u.code=${c}
                         left join fs_carry cr on cr.room=r.room and cr.code=${c}
                         where r.status='submitted' and (u.qty is not null or cr.qty is not null)
                           and not exists (select 1 from fs_round_lines l where l.round_id=r.id and l.code=${c})`;
      for (const r of rs) {
        if (!inKind(r.kind, cat)) continue;
        await q`insert into fs_round_lines(round_id, code, fixed, bf, emerg, ret, usage, suggest)
                values (${r.id}, ${c}, 0, ${r.bf}, 0, 0, ${r.usage}, ${requisition(r.bf + r.usage, pack)})`;
        n++;
      }
    }
    await log(q, me, 'setReqMode', { code: c, bycase: off, rounds: n });
    return { ok: true, rounds: n };
  });
}
async function receive(me: Me, req: any) {
  const id = num(req.id);
  return await sql.begin(async (q: any) => {
    const r = await lockRound(q, id);
    if (r.status !== 'approved') fail('bad_status');
    await q`update fs_rounds set status='received', received_by=${me.id}, received_at=now() where id=${id}`;
    await log(q, me, 'receive', { id });
    return { ok: true };
  });
}

async function cancelRound(me: Me, req: any) {
  const id = num(req.id);
  return await sql.begin(async (q: any) => {
    const r = await lockRound(q, id);
    if (r.status !== 'submitted') fail('bad_status');
    if (r.created_by !== me.id) need(me, 'pharm');
    await q`update fs_moves set round_id=null where round_id=${id}`;
    await q`delete from fs_usage where round_id=${id}`;
    await q`update fs_rounds set status='cancelled', cancelled_by=${me.id}, cancelled_at=now() where id=${id}`;
    await log(q, me, 'cancel', { id });
    return { ok: true };
  });
}

// ---------- เบิกฉุกเฉิน / ส่งคืน ----------
async function addMove(me: Me, req: any) {
  const room = String(req.room || ''), c = code(req.code), qty = num(req.qty);
  const kind = req.kind === 'return' ? 'return' : 'emerg';
  if (!(qty > 0)) fail('bad_qty');
  const d = await sql`select 1 from fs_drugs where code=${c}`;
  if (!d.length) fail('unknown_drug:' + c);
  const r = await sql`insert into fs_moves(room, code, kind, qty, note, created_by) values (${room}, ${c}, ${kind}, ${qty}, ${req.note || null}, ${me.id}) returning id`;
  return { ok: true, id: r[0].id };
}
async function delMove(me: Me, req: any) {
  const id = num(req.id);
  const r = await sql`select created_by, round_id from fs_moves where id=${id}`;
  if (!r.length) fail('not_found');
  if (r[0].round_id) fail('in_round');
  if (r[0].created_by !== me.id) need(me, 'pharm');
  await sql`delete from fs_moves where id=${id}`;
  return { ok: true };
}

// ---------- ข้อมูลหลัก (admin) ----------
async function importDrugs(me: Me, req: any) {
  need(me, 'admin');
  const rows = (req.rows || []).map((r: any) => ({
    code: code(r.code), ps_code: r.ps_code ? String(r.ps_code).trim() : null, name: String(r.name || r.code || '').trim(),
    pack: num(r.pack) > 0 ? num(r.pack) : 1, unit: r.unit ? String(r.unit).trim() : null,
    supplier: r.supplier === 'tam' ? 'tam' : 'main', buy: !!r.buy, active: r.active !== false,
  })).filter((r: any) => r.code && r.name);
  const seen = new Set<string>(), uniq = rows.filter((r: any) => !seen.has(r.code) && seen.add(r.code));
  return await sql.begin(async (q: any) => {
    for (let i = 0; i < uniq.length; i += 1000) {
      const chunk = uniq.slice(i, i + 1000);
      if (req.keepFlags) {
        await q`insert into fs_drugs ${q(chunk, 'code', 'ps_code', 'name', 'pack', 'unit', 'supplier', 'buy', 'active')}
                on conflict (code) do update set ps_code=excluded.ps_code, name=excluded.name, pack=excluded.pack, unit=excluded.unit, updated_at=now()`;
      } else {
        await q`insert into fs_drugs ${q(chunk, 'code', 'ps_code', 'name', 'pack', 'unit', 'supplier', 'buy', 'active')}
                on conflict (code) do update set ps_code=excluded.ps_code, name=excluded.name, pack=excluded.pack, unit=excluded.unit,
                supplier=excluded.supplier, buy=excluded.buy, active=excluded.active, updated_at=now()`;
      }
    }
    await log(q, me, 'importDrugs', { n: uniq.length });
    return { ok: true, n: uniq.length };
  });
}
async function setDrug(me: Me, req: any) {
  need(me, 'admin');
  const d = req.drug || {}, c = code(d.code);
  if (!c || !String(d.name || '').trim()) fail('bad_request');
  const cat = ['supply', 'liquid', 'tablet'].includes(d.cat) ? d.cat : guessCat(c);
  await sql`insert into fs_drugs(code, ps_code, name, pack, unit, supplier, buy, active, skip_req, cat)
            values (${c}, ${d.ps_code || null}, ${String(d.name).trim()}, ${num(d.pack) > 0 ? num(d.pack) : 1}, ${d.unit || null},
                    ${d.supplier === 'tam' ? 'tam' : 'main'}, ${!!d.buy}, ${d.active !== false}, ${!!d.skip_req}, ${cat})
            on conflict (code) do update set ps_code=excluded.ps_code, name=excluded.name, pack=excluded.pack, unit=excluded.unit,
            supplier=excluded.supplier, buy=excluded.buy, active=excluded.active, skip_req=excluded.skip_req, cat=excluded.cat, is_new=false, updated_at=now()`;
  return { ok: true };
}
async function importCarry(me: Me, req: any) {
  need(me, 'admin');
  const room = String(req.room || '');
  const agg = new Map<string, number>();
  for (const r of req.rows || []) { const c = code(r.code); if (c) agg.set(c, (agg.get(c) || 0) + num(r.qty)); }
  return await sql.begin(async (q: any) => {
    const rm = await q`select 1 from fs_rooms where code=${room}`;
    if (!rm.length) fail('bad_room');
    const known = new Set((await q`select code from fs_drugs`).map((d: any) => d.code));
    const rows = [], unknown: string[] = [];
    for (const [c, v] of agg) { if (known.has(c)) rows.push({ room, code: c, qty: v }); else unknown.push(c); }
    if (req.replace) await q`delete from fs_carry where room=${room}`;
    for (let i = 0; i < rows.length; i += 1000) {
      await q`insert into fs_carry ${q(rows.slice(i, i + 1000), 'room', 'code', 'qty')}
              on conflict (room, code) do update set qty=excluded.qty, updated_at=now()`;
    }
    await log(q, me, 'importCarry', { room, n: rows.length, replace: !!req.replace });
    return { ok: true, n: rows.length, unknown };
  });
}
async function setCarry(me: Me, req: any) {
  need(me, 'admin');
  const room = String(req.room || ''), c = code(req.code), v = num(req.qty);
  await sql`insert into fs_carry (room, code, qty) values (${room}, ${c}, ${v})
            on conflict (room, code) do update set qty=excluded.qty, updated_at=now()`;
  return { ok: true };
}
async function clearCarry(me: Me, req: any) {
  need(me, 'admin');
  const room = String(req.room || '');
  const r = await sql`delete from fs_carry where room=${room}`;
  await sql`insert into fs_log(emp_id, action, detail) values (${me.id}, 'clearCarry', ${JSON.stringify({ room, n: r.count })}::text::jsonb)`;
  return { ok: true, n: r.count };
}
async function setRole(me: Me, req: any) {
  need(me, 'admin');
  const id = String(req.emp_id || ''), role = String(req.role || '');
  if (!RANK[role] && role !== 'none') fail('bad_request');
  if (!(await getStaff(id))) fail('no_user');
  if (id === me.id && role !== 'admin') {
    const n = await sql`select count(*)::int n from fs_roles where role='admin' and emp_id<>${id}`;
    if (!n[0].n) fail('last_admin');
  }
  if (role === 'none') await sql`delete from fs_roles where emp_id=${id}`;
  else await sql`insert into fs_roles(emp_id, role) values (${id}, ${role}) on conflict (emp_id) do update set role=excluded.role, updated_at=now()`;
  await sql`insert into fs_log(emp_id, action, detail) values (${me.id}, 'setRole', ${JSON.stringify({ id, role })}::text::jsonb)`;
  return { ok: true };
}
async function setRoom(me: Me, req: any) {
  need(me, 'admin');
  const c = String(req.code || '').trim();
  if (!c || !String(req.name || '').trim()) fail('bad_request');
  const store = req.centrix_store ? String(req.centrix_store).trim() : null;
  await sql`insert into fs_rooms(code, name, sort, active, centrix_store) values (${c}, ${String(req.name).trim()}, ${num(req.sort)}, ${req.active !== false}, ${store})
            on conflict (code) do update set name=excluded.name, sort=excluded.sort, active=excluded.active, centrix_store=excluded.centrix_store`;
  return { ok: true };
}


// ---------- Min / Max / คงเหลือ (หน่วยห้องยา) — แสดงประกอบการพิจารณา ยังไม่ใช้คำนวณ ----------
async function importStock(me: Me, req: any) {
  need(me, 'admin');
  const room = String(req.room || '');
  const rm = await sql`select 1 from fs_rooms where code=${room}`;
  if (!rm.length) fail('bad_room');
  const known = new Set((await sql`select code from fs_drugs`).map((d: any) => d.code));
  const fx = new Map<string, any>(), bl = new Map<string, any>(), unknown = new Set<string>();
  const val = (v: unknown) => (v === null || v === undefined || v === '' ? null : (Number.isFinite(Number(v)) ? Number(v) : null));
  for (const r of Array.isArray(req.rows) ? req.rows : []) {
    const c = code(r.code); if (!c) continue;
    if (!known.has(c)) { unknown.add(c); continue; }
    const mn = val(r.min), mx = val(r.max), b = val(r.bal);
    if (mn !== null || mx !== null) fx.set(c, { room, code: c, qty: mx ?? 0, min_qty: mn });
    if (b !== null) bl.set(c, { room, code: c, qty: b });
  }
  return await sql.begin(async (q: any) => {
    if (req.replace) { await q`delete from fs_fixed where room=${room}`; if (bl.size) await q`delete from fs_balance where room=${room}`; }
    const F = [...fx.values()], B = [...bl.values()];
    for (let i = 0; i < F.length; i += 1000)
      await q`insert into fs_fixed ${q(F.slice(i, i + 1000), 'room', 'code', 'qty', 'min_qty')}
              on conflict (room, code) do update set qty=excluded.qty, min_qty=excluded.min_qty, updated_at=now()`;
    for (let i = 0; i < B.length; i += 1000)
      await q`insert into fs_balance ${q(B.slice(i, i + 1000), 'room', 'code', 'qty')}
              on conflict (room, code) do update set qty=excluded.qty, updated_at=now()`;
    await log(q, me, 'importStock', { room, minmax: F.length, bal: B.length, unknown: unknown.size });
    return { ok: true, minmax: F.length, bal: B.length, unknown: [...unknown] };
  });
}
async function clearStock(me: Me, req: any) {
  need(me, 'admin');
  const room = String(req.room || '');
  const a = await sql`delete from fs_fixed where room=${room}`, b = await sql`delete from fs_balance where room=${room}`;
  return { ok: true, n: a.count + b.count };
}
async function stockList(_me: Me, req: any) {
  const room = String(req.room || '');
  const rows = await sql`
    select coalesce(f.code, b.code) code, f.min_qty::float8 min, f.qty::float8 max, b.qty::float8 bal,
           greatest(f.updated_at, b.updated_at) updated_at
    from fs_fixed f full join (select * from fs_balance where room=${room}) b on b.code=f.code and b.room=f.room
    where coalesce(f.room, b.room)=${room}`;
  return { ok: true, rows };
}


// ---------- ยาเบิกนอกรอบ (By case) ----------
// ตั้งรายการยาที่ไม่ใส่ในรอบเบิก · replace=true ล้างของเดิมก่อน · ตัดออกจากรอบที่ยังรอตรวจด้วย และล้างยอดยกมาของรายการเหล่านั้น
async function setSkip(me: Me, req: any) {
  need(me, 'admin');
  const codes = [...new Set((Array.isArray(req.codes) ? req.codes : []).map(code).filter(Boolean))] as string[];
  return await sql.begin(async (q: any) => {
    if (req.replace) await q`update fs_drugs set skip_req=false, updated_at=now() where skip_req and not (code = any(${codes}))`;
    const u = await q`update fs_drugs set skip_req=${req.off ? false : true}, updated_at=now() where code = any(${codes}) and skip_req is distinct from ${req.off ? false : true} returning code`;
    const known = new Set((await q`select code from fs_drugs where code = any(${codes})`).map((d: any) => d.code));
    let removed = 0, carry = 0;
    if (!req.off) {
      const del = await q`delete from fs_round_lines l using fs_rounds r, fs_drugs d
                          where l.round_id=r.id and r.status='submitted' and d.code=l.code and d.skip_req`;
      removed = del.count;
      const c = await q`delete from fs_carry c using fs_drugs d where d.code=c.code and d.skip_req`;
      carry = c.count;
    }
    const total = (await q`select count(*)::int n from fs_drugs where skip_req`)[0].n;
    await log(q, me, 'setSkip', { n: codes.length, changed: u.count, removed, carry, off: !!req.off, replace: !!req.replace });
    return { ok: true, changed: u.count, total, removed, carry, unknown: codes.filter(c => !known.has(c)) };
  });
}

const ACTIONS: Record<string, (me: Me, req: any) => Promise<unknown>> = {
  boot, roomData, round: getRound, staffList, usageReport, stockList,
  createRound, saveAdjust, approve, setIssued, setPack, setReqMode, receive, cancelRound, addMove, delMove,
  importUsage, deleteUsage,
  importDrugs, setDrug, setRole, setRoom,
  importCarry, setCarry, clearCarry, importStock, clearStock, setSkip,
  changePw,
};

Deno.serve(async (r: Request) => {
  if (r.method === 'OPTIONS') return new Response(null, { headers: CORS });
  if (r.method === 'GET') return out({ ok: true, name: 'ch9-drugreq', time: Date.now() });
  let req: any;
  try { req = JSON.parse(await r.text()); } catch { return out({ ok: false, code: 'bad_request' }); }
  try {
    if (req.a === 'login') return out(await login(req));
    if (req.a === 'ping') { await sql`select 1`; return out({ ok: true }); }
    const me = await auth(req.token);
    if (!me) return out({ ok: false, code: 'auth' });
    const fn = ACTIONS[req.a];
    if (!fn) return out({ ok: false, code: 'bad_request' });
    return out(await fn(me, req));
  } catch (e) {
    if (!(e instanceof E)) console.error(e);
    return out({ ok: false, code: String((e as Error)?.message || e) });
  }
});
