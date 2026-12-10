-- ยาที่เบิกนอกรอบ (By case) — ไม่ใส่ในรอบเบิกประจำสัปดาห์ แต่ยังเก็บยอดใช้ไว้ดูย้อนหลัง
alter table public.fs_drugs add column if not exists skip_req boolean not null default false;
