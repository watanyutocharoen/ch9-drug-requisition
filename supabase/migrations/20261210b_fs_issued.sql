-- ยอดที่คลังจ่ายจริง (หน่วยห้องยา) — บันทึกไว้ดูประกอบ ไม่นำไปทบยอดรอบหน้า
alter table public.fs_round_lines add column if not exists issued numeric;
