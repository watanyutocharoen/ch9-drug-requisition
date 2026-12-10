-- ยาใหม่ที่ระบบเพิ่มอัตโนมัติจากไฟล์ Centrix (ยังไม่ได้ตรวจขนาดหน่วยคลัง)
alter table public.fs_drugs add column if not exists is_new boolean not null default false;
