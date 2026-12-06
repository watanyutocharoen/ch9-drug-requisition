-- เบิกตามยอดจ่าย + เกณฑ์ 60% + ยอดยกไป (ค้างเบิก) + ยอดใช้รายสัปดาห์ย้อนหลัง
alter table public.fs_rooms add column if not exists centrix_store text;

create table if not exists public.fs_carry (
  room text not null references public.fs_rooms(code) on update cascade,
  code text not null references public.fs_drugs(code) on update cascade,
  qty numeric not null default 0,       -- ยอดยกไป (หน่วยจ่าย): บวก = ค้างเบิก, ลบ = เบิกเกินไว้แล้ว หักรอบหน้า
  updated_at timestamptz not null default now(),
  primary key (room, code)
);
alter table public.fs_carry enable row level security;

create table if not exists public.fs_usage (
  room text not null references public.fs_rooms(code) on update cascade,
  period_start date not null,
  period_end date not null,
  code text not null,                   -- ไม่ผูก FK เพื่อเก็บยอดใช้ของรหัสที่ยังไม่มีในรายการยาได้
  qty numeric not null default 0,       -- ยอดจ่าย (หน่วยจ่าย)
  round_id bigint references public.fs_rounds(id) on delete set null,
  created_at timestamptz not null default now(),
  primary key (room, period_start, period_end, code)
);
create index if not exists fs_usage_room_end on public.fs_usage (room, period_end desc);
alter table public.fs_usage enable row level security;

update public.fs_rooms set centrix_store = case code
  when 'M1' then 'Pharmacy Building 1_OPD_1'
  when 'M2' then 'Pharmacy Building 3_OPD (Med)'
  when 'M4' then 'Pharmacy Building 3_IPD'
  when 'PKS' then 'Pharmacy Building 1_OPD (SSO)'
  else centrix_store end;
