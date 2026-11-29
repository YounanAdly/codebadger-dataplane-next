# Review Recovery Runbook (V5.1)

كيفية تشخيص واستعادة مراجعات Codrevia بعد أي انقطاع. البنية: الـwebhook يسجّل مهمة دائمة قبل الـack، والتنفيذ يعمل في الخلفية (`after()` + lease/fencing)، والـcron كل دقيقة يستكمل ما توقف، وكل دفعة تُحفظ لحظة نجاحها (checkpoint/resume).

## ⚠️ وضع Vercel Hobby المؤقت (حتى تجهيز السيرفر المخصص)

بما أن Hobby لا يدعم cron كل دقيقة ويقصر Function duration على **300 ثانية**، التشغيل الحالي يعتمد على **جدول خارجي (cron-job.org)** يستدعي نقطتين مصادقتين — الـscheduler ينتظر **HTTP acknowledgment فقط**؛ `after()` (waitUntil) يكمل المراجعة داخل نفس الـFunction invocation بمعزل تام عن اتصال الـscheduler، بحد أقصى عمر الـFunction (300s).

| الهدف | Method | URL | التكرار | Header |
|---|---|---|---|---|
| Data Plane Worker | GET | `https://<dataplane-domain>/api/review-worker` | كل دقيقة | `Authorization: Bearer <DATAPLANE_CRON_SECRET>` |
| Control Plane Cleanup | GET | `https://<cp-domain>/api/maintenance/review-cleanup` | كل ساعة | `Authorization: Bearer <CONTROL_PLANE_CRON_SECRET>` |

- الاستجابة المتوقعة: `200 {ok, claimed, runId}` خلال 1–2 ثانية (الـworker يدّعي مهمة واحدة ويسلّمها لـ`after()` — لا ينتظر المراجعة).
- أوقف "Retry on fail" في cron-job.org (التكرار آمن أصلًا: claim ذري + lease/fencing، لكنه ضجيج).
- **إعدادات Hobby المفعلة بالكود**: `maxDuration = 300` على `review-worker` و`webhook` و`azure-webhook` + ميزانية زمنية افتراضية `240000` (تقاطع ناعم قبل القتل الصلب بهامش ~60 ثانية).
- **إعدادات Hobby عبر env**: `REVIEW_TIME_BUDGET_MS=240000` · `REVIEW_LEASE_TTL_MS=300000` · `REVIEW_LEASE_RENEW_INTERVAL_MS=45000` · `CRON_SECRET` (قيمة مختلفة لكل ريبو).
- `vercel.json` في الريبوين أصبحا `{}` مؤقتًا — **عند الانتقال للسيرفر المخصص (أو Pro)**: أعد سطرَي crons (dataplane: `/api/review-worker` كل دقيقة · CP: `/api/maintenance/review-cleanup` كل ساعة)، وارفع `maxDuration` إلى 800 في المسارات الثلاثة، وضع `REVIEW_TIME_BUDGET_MS=740000`.



## الحالات على صفحة الـRun (الـDashboard)

| الحالة | المعنى | الإجراء |
|---|---|---|
| `queued` | مسجلة بانتظار التنفيذ (تنفيذ after() لم يبدأ أو السعة ممتلئة) | لا شيء — cron يلتقطها ≤60 ثانية |
| `running` | تنفيذ حي (heartbeat كل 45 ثانية) | راقب الـtimeline: خطوة/دفعة بالحالة |
| `interrupted` | توقف ناعم (ميزانية زمن / فقدان lease / نشر غير مؤكد) — الـcheckpoints محفوظة | cron يكملها تلقائيًا، أو زر "استكمال من الخطوة N/M" |
| `failed (transient)` | فشل قابل لإعادة المحاولة (503/حصة/JSON ضمن الميزانية) | cron يعيد بعد backoff؛ retry اليدوي متاح |
| `failed (permanent)` | فشل قاطع (إعداد غير صالح / JSON بعد 3 محاولات) | زر Retry بعد إصلاح السبب (قواعد/إعدادات) |
| `superseded` | استُبدلت بمراجعة أحدث (push جديد أثناء التنفيذ) | لا إجراء |
| `skipped` | مكرر/فرع معطل/frash صغير | لا إجراء |

## عند فشل تسجيل المهمة (Durable Enqueue Failed)

الـwebhook يرد **503** — لا يُقبل أي ack بدون تسجيل دائم:

1. **Azure DevOps**: يعيد الإرسال تلقائيًا (backoff محدود) — تحقق من Service Hooks → History.
2. **GitLab**: يعيد الإرسال تلقائيًا لفترة.
3. **GitHub**: لا يعيد تلقائيًا — Webhooks → إعداد الـrepo → Recent Deliveries → حدد الـdelivery الفاشل → **Redeliver**.
4. التنبيه: إن ضُبط `ALERT_WEBHOOK_URL` وصل إشعار مستقل حتى مع سقوط الـControl Plane.

## مفاتيح التشخيص

- **Timeline**: `GET /api/projects/[slug]/runs/[runId]/timeline` — الأحداث بترتيبها: `batch_attempt/batch_completed/json_rejected (بتشخيص بنيوي آمن)/reconcile_pass/…`.
- **التوكنز المستهلكة**: `prompt/output/thoughts` لكل محاولة في الـtimeline.
- **نشر غير مؤكد**: أحداث `reconcile_pass` — البحث بالماركر `codrevia-review:<hash>` بترقيم كامل + إعادة تحقق متباعدة قبل أي إعادة نشر.
- **الـlease**: خطأ `lease lost` في اللوج = العامل فقد الملكية (انتهت TTL أو استُبدل) — cron يتولى الاستكمال تلقائيًا.

## Rollback

- `REVIEW_EXECUTION_MODE=inline` → تنفيذ متزامن داخل الـwebhook (نفس الـlease/fencing والـcheckpoints).
- `WORKER_DISABLED=1` → تعطيل worker الـcron (الخارجي أو Vercel).
- على Hobby: `maxDuration = 300` مفعّل في المسارات الثلاثة — ارفعه لـ800 على Pro/dedicated.

## متغيرات بيئة الداتا بليم ذات الصلة

`REVIEW_EXECUTION_MODE` · `REVIEW_TIME_BUDGET_MS` · `REVIEW_LEASE_TTL_MS` · `REVIEW_LEASE_RENEW_INTERVAL_MS` · `PUBLISH_INTENT_TTL_MS` · `RECONCILE_RECHECK_DELAY_MS` · `RECONCILE_MAX_ROUNDS` · `REVIEW_PUBLISH_ATTEMPTS_MAX` · `REVIEW_JSON_RETRY_MAX` · `REVIEW_TRANSIENT_BACKOFF_BASE_MS` · `CRON_SECRET` · `WORKER_DISABLED` · `ALERT_WEBHOOK_URL` · `AI_REQUEST_DEBUG=1` (لوجات مفصلة).
