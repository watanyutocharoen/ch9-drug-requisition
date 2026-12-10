-- หมวดใบเบิก: supply = เวชภัณฑ์, liquid = ยาครีม/ยาฉีด/ยาน้ำ (ยาอื่นที่ไม่ใช่ยาเม็ด), tablet = ยาเม็ด
-- ค่าตั้งต้นเดาจากรหัสยา แล้วระบบอัปเดตจาก Item Type + Stock Group ของไฟล์ Centrix ทุกครั้งที่อัปโหลด
alter table public.fs_drugs add column if not exists cat text;
update public.fs_drugs set cat = case
  when substr(code,4,1) in ('L','O','S') and substr(code,5,1)='T' then 'tablet'
  when substr(code,4,1) in ('L','O','S') and substr(code,5,1) in ('I','L','C','D') then 'liquid'
  else 'supply' end
where cat is null;

-- ชนิดรอบเบิก: all = รวมทุกหมวด, mon = เวชภัณฑ์ + ยาครีม/ยาฉีด/ยาน้ำ (วันจันทร์), thu = ยาเม็ด (วันพฤหัส)
alter table public.fs_rounds add column if not exists kind text not null default 'all';
alter table public.fs_rounds drop constraint if exists fs_rounds_kind_chk;
alter table public.fs_rounds add constraint fs_rounds_kind_chk check (kind in ('all','mon','thu'));
