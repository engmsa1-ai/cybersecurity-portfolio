# برنامه توسعه ۱۰۰ مرحله‌ای Rust Enterprise Cybersecurity

**Repository:** `engmsa1-ai/cybersecurity-portfolio`  
**Branch:** `migration/remove-typescript-rust-backend`  
**PR:** [#61](https://github.com/engmsa1-ai/cybersecurity-portfolio/pull/61)

سیاست انتشار: PR در وضعیت Draft می‌ماند. ادغام، جایگزینی برنامه فعلی و استقرار Production تا تکمیل تست امنیتی، برابری قابلیت‌ها، staging و تأیید صریح انجام نمی‌شود. ثبت کد یا workflow به معنی موفقیت تست نیست.

## 1–10. پایه و CI

- **1.** CSRF فقط برای حساب فعال — پیاده‌سازی شده.
- **2.** parser سخت‌گیرانه توکن CSRF — ثبت شده؛ اتصال route باقی است.
- **3.** محدودیت عمر نشست ۱۲ ساعته در DB — migration ثبت شده.
- **4.** محدودیت last_seen پیش از expiry — migration ثبت شده.
- **5.** مستندسازی مرزهای session و auth — انجام شده.
- **6.** تست ورودی نشست نامعتبر بدون DB — ثبت شده.
- **7.** تست عمر نامعتبر نشست پیش از DB — ثبت شده.
- **8.** CI فرمت، Clippy، تست، build و audit Rust — workflow ثبت شده؛ نتیجه نامعلوم.
- **9.** CI اجرای migrationهای 001–008 روی PostgreSQL موقت — workflow ثبت شده؛ نتیجه نامعلوم.
- **10.** SQL smoke test برای schema، RLS و triggerها — ثبت شده؛ نتیجه نامعلوم.

## 11–20. Migration و schema

- **11.** بررسی ترتیب و وابستگی migrationها.
- **12.** اجرای زنجیره روی PostgreSQL 16 پاک.
- **13.** آزمون ارتقا از schema قبلی.
- **14.** بررسی extensionها و نسخه‌های PostgreSQL.
- **15.** اعتبارسنجی foreign keyها و رفتار حذف.
- **16.** آزمون CHECK constraintهای مرزی.
- **17.** بازبینی indexها و partial indexها.
- **18.** ثبت checksum و تاریخچه migration.
- **19.** تشخیص schema drift در staging.
- **20.** مستندسازی forward-fix و بازیابی migration.

## 21–30. نقش DB و RLS

- **21.** تعریف نقش اختصاصی runtime پورتال.
- **22.** جداکردن runtime از مالک جدول‌ها.
- **23.** ممنوع‌کردن SUPERUSER و BYPASSRLS.
- **24.** اعطای حداقل دسترسی portal_sessions.
- **25.** حذف grantهای پیش‌فرض غیرضروری PUBLIC.
- **26.** تست privilege برای runtime و scanner.
- **27.** بازبینی SECURITY DEFINER و search_path.
- **28.** بررسی ENABLE و FORCE RLS.
- **29.** تست RLS با نقش غیرمالک.
- **30.** آزمون tenant context خالی و نامعتبر.

## 31–40. نشست و عملیات

- **31.** تست یکپارچه create/validate/revoke نشست.
- **32.** تست حساب فعال و غیرفعال.
- **33.** تست مرز دقیق expiry.
- **34.** آزمون هم‌زمانی validate و revoke.
- **35.** آزمون ایجاد نشست هم‌زمان.
- **36.** پاک‌سازی محدود نشست‌های منقضی.
- **37.** تعریف idle timeout مستقل.
- **38.** metric امن بدون ثبت token.
- **39.** طبقه‌بندی خطا و fail-closed.
- **40.** مستندسازی اثر backup/restore بر نشست.

## 41–50. OIDC و PKCE

- **41.** تعریف مدل state، nonce، verifier و expiry — اسکیمای ذخیره‌سازی PostgreSQL در Migration 009 و توابع محدود دسترسی در Migration 010 اضافه شد؛ مدل Rust و Repository SQLx برای ایجاد/مصرف با نقش runtime نوشته شد.
- **42.** تولید PKCE verifier با CSPRNG.
- **43.** پیاده‌سازی S256 challenge.
- **44.** تست‌بردارهای PKCE — پیاده‌سازی شده؛ تست مثبت، منفی و ورودی بدشکل پاس شده است.
- **45.** ذخیره و مصرف اتمیک تراکنش OIDC — Migration 010 دو تابع محدود SECURITY DEFINER برای ایجاد و مصرف اتمیک تراکنش اضافه کرد؛ Repository در Rust به این توابع متصل شد. آزمون PostgreSQL/Rust برای Nonce اشتباه، PKCE، Replay و مصرف هم‌زمان اضافه شد؛ نتیجه CI در انتظار است.
- **46.** حفاظت رمزنگاری verifier در حالت سکون — primitive رمزنگاری ChaCha20-Poly1305 با AAD متصل به key ID و State hash، اعتبارسنجی PKCE، zeroization و keyring با encrypt روی کلید فعال/decrypt روی نسخه‌های نگهداری‌شده پیاده‌سازی شد؛ secret-manager integration و اتصال کامل به مسیرهای Authorization/Callback باقی است؛ primitive cookie مرورگر جداگانه در مرحله ۴۷ افزوده شده است.
- **47.** اتصال تراکنش به مرورگر با cookie موقت — primitiveهای ساخت/پاک‌سازی `__Host-gl_oidc_state` و `__Host-gl_oidc_nonce` با `Secure; HttpOnly; SameSite=Lax; Path=/`، محدودیت ۱۰ دقیقه، رد cookie تکراری و تطبیق constant-time اضافه شد؛ اتصال به routeهای OIDC هنوز باقی است.
- **48.** اعتبارسنجی redirect URI ثبت‌شده — سازندهٔ درخواست Entra فقط HTTPS، میزبان معتبر، بدون credential/query/fragment و رشتهٔ URI دقیق را می‌پذیرد؛ تست‌های منفی URI اضافه شد.
- **49.** ساخت authorization URL امن — ماژول Rust برای Entra v2، response_type=code، response_mode=query، scope محدود OIDC و PKCE S256 اضافه شد؛ هنوز به route آغاز ورود متصل نیست.
- **50.** تعریف timeout و محدودیت پاسخ OIDC — تبادل token با timeout ده‌ثانیه‌ای، بدون redirect و سقف پاسخ ۶۴ کیلوبایت پیاده‌سازی شد؛ ID token با سقف ۱۶ کیلوبایت پذیرفته می‌شود.

## 51–60. Microsoft Entra

- **51.** دریافت discovery فقط HTTPS و بدون redirect.
- **52.** اعتبارسنجی issuer و origin endpointها.
- **53.** تست cache و چرخش JWKS.
- **54.** تبادل authorization code با محدودیت زمانی — کلاینت confidential Entra با redirect URI ثابت، secret صفرسازی‌شونده، PKCE verifier و پاسخ محدودشده اضافه شد؛ اتصال به callback route و تست endpoint واقعی Entra باقی است.
- **55.** جلوگیری از callback و code replay.
- **56.** اتصال verifier ID Token به nonce — متد مستقل `verify_id_token` با امضای RS256/JWKS، audience وب‌کلاینت، tenant/issuer/version، زمان صدور، nonce یک‌بارمصرف و قواعد `azp` اضافه شد؛ تست‌های منفی امضا/nonce/audience ثبت شدند.
- **57.** اعتبارسنجی issuer، audience، tenant و زمان.
- **58.** رد الگوریتم و کلید ضعیف.
- **59.** اتصال حساب با issuer و subject تغییرناپذیر.
- **60.** تست کامل در Entra غیرتولیدی.

## 61–70. ورود و حفاظت HTTP

- **61.** route آغاز ورود Rust.
- **62.** route callback با state یک‌بارمصرف — parser مستقل Rust برای query پاسخ Entra اضافه شد؛ پارامترهای تکراری/ناشناخته، پاسخ خطای Provider، کد نامعتبر، state غیر canonical، query بزرگ و percent-encoding معیوب را fail-closed رد می‌کند. helper مرورگر State cookie را constant-time تطبیق می‌دهد و دقیقاً یک Nonce cookie canonical می‌خواهد؛ تست‌های مثبت/منفی برای تطبیق، فقدان، تکرار و مقدار نامعتبر State/Nonce افزوده شدند. اتصال HTTP و مصرف تراکنش هنوز باقی است.
- **63.** ایجاد نشست پس از OIDC موفق.
- **64.** cookie امن host-only و Secure.
- **65.** چرخش شناسه نشست پس از ورود.
- **66.** اتصال CSRF به تمام routeهای تغییردهنده.
- **67.** اعتبارسنجی Origin و Referer.
- **68.** محدودیت method، body و timeout.
- **69.** خروج با revoke سمت سرور.
- **70.** rate limit ورود و callback.

## 71–80. مجوزدهی و حسابرسی

- **71.** tenant context از membership معتبر.
- **72.** ماتریس متمرکز نقش و مجوز.
- **73.** کنترل assignment در Rust service.
- **74.** تست نقش‌های سازمانی پنج‌گانه.
- **75.** تست ارتقای افقی و عمودی دسترسی.
- **76.** تست تعویض شناسه tenant.
- **77.** محدودسازی evidence_scanner به tenant مجاز.
- **78.** ثبت رویدادهای auth و authorization.
- **79.** حذف secret از audit metadata.
- **80.** request ID امن و خطای بدون افشای SQL.

## 81–90. API و قابلیت‌ها

- **81.** قراردادهای نسخه‌دار API.
- **82.** مقایسه API Rust با نسخه فعلی.
- **83.** workflow مدیریت engagement.
- **84.** workflow scope items با جداسازی tenant.
- **85.** workflow ارزیابی کنترل‌ها و maturity.
- **86.** ذخیره metadata شواهد در object storage خصوصی.
- **87.** اسکن بدافزار قبل از available شدن evidence.
- **88.** workflow یافته‌ها و severity.
- **89.** workflow remediation و شواهد تکمیل.
- **90.** گزارش PDF، hash و چرخه تأیید.

## 91–100. آمادگی انتشار

- **91.** کنترل مجوز انتشار گزارش.
- **92.** pagination، sorting و filtering محدود.
- **93.** کنترل هم‌زمانی رکوردهای قابل تغییر.
- **94.** idempotency برای عملیات قابل retry.
- **95.** آزمون RTL فارسی و دسترس‌پذیری.
- **96.** end-to-end test برای workflowهای اصلی.
- **97.** security regression برای CSRF و replay.
- **98.** SBOM، audit وابستگی و provenance.
- **99.** load test برای API و session.
- **100.** staging، smoke test، rollback، restore و تأیید صریح انتشار.

## وضعیت شواهد

- PKCE S256 primitive در Rust اضافه شده و سه آزمون اختصاصی آن روی commit `2f8c5b5` موفق بوده‌اند. رمزنگاری envelope با ChaCha20-Poly1305 و keyring چرخش کلید اضافه شده و آزمون‌های round-trip، tamper، state-binding، key-id، unknown-key و duplicate-key نیز نوشته شده‌اند؛ اجرای CI این تغییرات هنوز تأیید نشده است. Migration 009 نیز جدول تراکنش OIDC را با digestهای State/Nonce، envelope رمز‌شدهٔ verifier، محدودیت عمر ۱۰ دقیقه، RLS اجباری و دسترسی پیش‌فرض مسدود اضافه می‌کند؛ اجرای CI این Migration هنوز تأیید نشده است.

- Migrationها، SQL smoke test و Rust/PostgreSQL repository integration test روی commit پیشین اجرا شدند؛ Rust Clippy روی همان commit شکست کامپایل در یک assertion آزمایشی داشت و اصلاح آن در commit بعدی ثبت شده است. CI باید روی HEAD جدید دوباره تأیید شود.
- workflow پایگاه داده هشت migration را روی PostgreSQL 16 موقت اجرا و SQL smoke test را بررسی می‌کند.
- پورتال Rust هنوز پوسته server-rendered است؛ ورود Entra، اتصال CSRF به routeها، API چندمستاجری و برابری workflowها کامل نیست.
- verifier سخت‌گیرانه OIDC نباید تضعیف شود.
- خطای rate limit در Vercel، نتیجه تست Rust نیست.
- هیچ مجوزی برای انتشار Production صادر نشده است.

## دروازه انتشار

همه تست‌های Rust و PostgreSQL باید روی commit نهایی موفق باشند؛ RLS با نقش غیرمالک آزمایش شود؛ Entra Authorization Code + PKCE و CSRF و جداسازی tenant در staging تأیید شوند؛ برابری قابلیت‌ها، SBOM، backup/restore و rollback مستند شوند؛ سپس تأیید صریح برای merge و deploy گرفته شود.

مرحله تکمیلی: parser مستقل query callback در `portal-rust/src/oidc_callback.rs` اضافه و در crate پورتال export شد. helper مرورگر نیز تطبیق State cookie و حضور یک Nonce cookie canonical را پیش از هر عملیات DB/Token Exchange الزام می‌کند. تطبیق Nonce با مقدار ذخیره‌شده در تراکنش و مسیرهای HTTP هنوز باقی است. این لایه به‌تنهایی احراز هویت محسوب نمی‌شود.
