"""نصوص البوت بالعربي، وأسماء التسريبات وأنواع البيانات."""
from __future__ import annotations

WELCOME = (
    "أهلاً 👋\n\n"
    "البوت ده بيقولك إيميلك ظهر في أنهي تسريبات بيانات، وبيفحص الباسورد "
    "من غير ما يتبعت لأي حد.\n\n"
    "مهم: مابيعرضش باسوردات ولا بيانات مسربة، بيقول بس: التسريب اسمه إيه، "
    "إمتى حصل، وإيه نوع البيانات اللي اتسربت. وبيوري النتيجة لصاحب الإيميل بس، "
    "بعد ما يأكد إنه صاحبه."
)

HELP = (
    "طريقة الاستخدام:\n\n"
    "🔍 فحص إيميل\n"
    "تبعته، يوصلك كود على الإيميل ده، تكتبه هنا، وبعدها بيوريك التسريبات.\n\n"
    "🔑 فحص باسورد\n"
    "تبعته، يتشغّل عليه SHA-1 على السيرفر، وأول 5 حروف بس من البصمة هي اللي "
    "بتتبعت لـ Have I Been Pwned. الباسورد نفسه مابيخرجش من هنا، والرسالة بتتمسح "
    "فوراً. النتيجة: اتسرب كام مرة.\n\n"
    "🗑 امسح بياناتي\n"
    "بيمسح كل حاجة البوت عارفها عنك.\n\n"
    "مابنفحصش أرقام تليفونات: مفيش مصدر تسريبات رسمي بيتيح البحث برقم تليفون، "
    "واللي بيعمل كده بيبيع داتا مسربة، وده مش هتلاقيه هنا."
)

ASK_EMAIL = (
    "ابعت الإيميل اللي عايز تفحصه.\n"
    "هيوصلك كود تحقق عليه، عشان النتيجة تظهر لصاحبه بس."
)

ASK_CODE = "وصلك كود 6 أرقام على {email}. اكتبه هنا.\nالكود صالح {minutes} دقيقة."

CODE_SENT = "بعته على {email}. لو مش لاقيه، بص في السبام."

CODE_WRONG = "الكود مش صح. جرّب تاني. فاضلك {left} محاولات."

CODE_LOCKED = "خلاص المحاولات خلصت. اطلب كود جديد من «🔍 فحص إيميل»."

CODE_EXPIRED = "الكود انتهت صلاحيته. اطلب كود جديد من «🔍 فحص إيميل»."

CODE_MISSING = "مفيش كود شغال دلوقتي. ابدأ من «🔍 فحص إيميل»."

CODE_RATE_LIMITED = "طلبت أكواد كتير. استنى {minutes} دقيقة وجرّب تاني."

LOOKUP_RATE_LIMITED = "عملت فحوصات كتير في وقت قصير. استنى شوية وجرّب تاني."

MAIL_FAILED = (
    "مقدرتش أبعت الكود على الإيميل ده. اتأكد إن الإيميل مكتوب صح، أو جرّب تاني بعد شوية."
)

MAIL_DISABLED = (
    "فحص الإيميل مش متفعّل على البوت ده دلوقتي (الإعداد بتاع إرسال الإيميلات مش مظبوط).\n"
    "فحص الباسورد شغال عادي."
)

EMAIL_CHECK_DISABLED = (
    "فحص الإيميل محتاج مفتاح API من Have I Been Pwned، والبوت مش متظبط بيه.\n"
    "فحص الباسورد شغال من غير مفتاح، جرّبه."
)

BAD_EMAIL = "ده مش شكل إيميل صحيح. ابعته تاني، زي name@example.com"

ASK_PASSWORD = (
    "ابعت الباسورد اللي عايز تفحصه.\n\n"
    "هيتحسب هنا SHA-1، وأول 5 حروف من البصمة بس هي اللي بتتبعت. الرسالة "
    "بتتمسح فوراً بعد الفحص.\n\n"
    "الأفضل إنك تبعته في رسالة لوحدها، وبعد الفحص غيّره لو طلع مسرّب."
)

PASSWORD_CLEAN = (
    "الباسورد ده مش موجود في قاعدة Pwned Passwords. \n"
    "ده مش معناه إنه قوي: لو قصير أو مستخدم في أكتر من موقع، غيّره."
)

PASSWORD_FOUND = (
    "الباسورد ده ظهر {count} مرة في تسريبات معروفة. غيّره فوراً، ومتستخدمهوش "
    "في أي موقع تاني."
)

PHONE_NOT_SUPPORTED = (
    "أرقام التليفونات مابنفحصهاش. مفيش مصدر تسريبات رسمي بيتيح البحث برقم، "
    "والبوتات اللي بتعمل كده بتشتغل على داتا مسربة، وده مش هينفع هنا.\n\n"
    "لو عايز تتطمن على رقمك: فعّل التحقق بخطوتين، ومتستخدمش الرقم ده في "
    "استرجاع حسابات مهمة لوحده."
)

DELETED = "تم. مسحت كل حاجة عنك من قاعدة البوت."

ERROR = "حصلت مشكلة مؤقتة. جرّب تاني بعد شوية."

EMAIL_NOT_VERIFIED = (
    "الإيميل ده مش متأكد إنه بتاعك. لازم كود التحقق الأول من «🔍 فحص إيميل»."
)

BTN_EMAIL = "🔍 فحص إيميل"
BTN_PASSWORD = "🔑 فحص باسورد"
BTN_HELP = "❓ مساعدة"
BTN_DELETE = "🗑 امسح بياناتي"

BUTTONS = [BTN_EMAIL, BTN_PASSWORD, BTN_HELP, BTN_DELETE]

MONTHS_AR = [
    "يناير",
    "فبراير",
    "مارس",
    "أبريل",
    "مايو",
    "يونيو",
    "يوليو",
    "أغسطس",
    "سبتمبر",
    "أكتوبر",
    "نوفمبر",
    "ديسمبر",
]

# أنواع البيانات اللي بترجع من HIBP بالإنجليزي، وترجمتها
DATA_CLASSES_AR = {
    "email addresses": "عناوين إيميل",
    "passwords": "باسوردات",
    "usernames": "أسماء مستخدمين",
    "ip addresses": "عناوين IP",
    "names": "أسماء",
    "phone numbers": "أرقام تليفونات",
    "partial phone numbers": "أرقام تليفونات جزئية",
    "physical addresses": "عناوين سكن",
    "dates of birth": "تواريخ ميلاد",
    "genders": "النوع",
    "geographic locations": "مواقع جغرافية",
    "job titles": "مسميات وظيفية",
    "employers": "جهات عمل",
    "social media profiles": "حسابات سوشيال ميديا",
    "password hints": "تلميحات باسورد",
    "security questions and answers": "أسئلة أمان وإجاباتها",
    "credit cards": "كروت بنكية",
    "partial credit card data": "بيانات كارت جزئية",
    "bank account numbers": "أرقام حسابات بنكية",
    "government issued ids": "أرقام هوية رسمية",
    "nationalities": "جنسيات",
    "auth tokens": "توكنات دخول",
    "device information": "معلومات أجهزة",
    "browser user agent details": "تفاصيل متصفح",
    "purchases": "مشتريات",
    "spoken languages": "لغات",
    "time zones": "مناطق زمنية",
    "website activity": "نشاط على الموقع",
    "historical passwords": "باسوردات قديمة",
    "password strength": "قوة الباسورد",
    "private messages": "رسائل خاصة",
    "chat logs": "سجلات محادثات",
    "photos": "صور",
    "avatars": "صور بروفايل",
    "account balances": "أرصدة حسابات",
    "income levels": "مستويات دخل",
    "education levels": "مستويات تعليم",
    "salutations": "ألقاب",
    "ages": "أعمار",
    "financial transactions": "معاملات مالية",
    "crypto wallet addresses": "عناوين محافظ كريبتو",
    "social connections": "علاقات وأصدقاء",
    "recovery email addresses": "إيميلات استرجاع",
    "email messages": "رسائل إيميل",
    "user photos": "صور مستخدمين",
    "links to social profiles": "لينكات بروفايلات",
    "sms messages": "رسائل SMS",
    "tax records": "سجلات ضريبية",
    "passport numbers": "أرقام باسبور",
    "credit status information": "بيانات تقييم ائتماني",
    "debit cards": "كروت خصم",
    "marital statuses": "حالة اجتماعية",
    "military service records": "سجلات خدمة عسكرية",
    "partial government issued ids": "أجزاء من أرقام هوية",
    "religious beliefs": "معتقدات دينية",
    "sexual orientations": "توجهات جنسية",
    "union memberships": "عضوية نقابات",
    "vehicle registrations": "بيانات مركبات",
    "written comments": "تعليقات مكتوبة",
    "occupations": "مهن",
    "personal health data": "بيانات صحية",
    "payment histories": "سجلات مدفوعات",
    "security questions": "أسئلة أمان",
    "support tickets": "تذاكر دعم",
    "surveys": "استبيانات",
    "totp secrets": "مفاتيح تحقق بخطوتين",
    "browsing histories": "سجل تصفح",
    "bookings": "حجوزات",
}


def translate_data_classes(classes: list[str]) -> list[str]:
    out = []
    for item in classes:
        out.append(DATA_CLASSES_AR.get(item.strip().lower(), item))
    return out
