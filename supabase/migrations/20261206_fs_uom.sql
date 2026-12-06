-- หน่วยห้องยา (UOM จาก Centrix) สำหรับแสดงจำนวนเบิกเป็นหน่วยห้องยา และส่งไปคีย์ Mid app
alter table public.fs_drugs add column if not exists uom text;
