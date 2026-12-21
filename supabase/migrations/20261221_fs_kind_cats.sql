-- ชนิดรอบ = หมวดที่เลือกเบิก (supply/liquid/tablet ต่อด้วย +) หรือ all · คงค่าเก่า mon/thu
alter table public.fs_rounds drop constraint if exists fs_rounds_kind_chk;
alter table public.fs_rounds add constraint fs_rounds_kind_chk check (kind ~ '^(all|mon|thu|(supply|liquid|tablet)(\+(supply|liquid|tablet))*)$');
