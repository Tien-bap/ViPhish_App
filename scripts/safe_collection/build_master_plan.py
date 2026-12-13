#!/usr/bin/env python3
"""Build the versioned SAFE candidate pool, 348-slot CSV and review pilot.

Candidate URLs in this source were checked against first-party pages or
first-party instructions on 2026-12-08. This builder does not visit URLs.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "reports/safe_collection_plan"
CHECKED = "2026-12-08"

# candidate_id, tier, URL, brand, industry, function, expected language,
# provisional distribution group, match bucket, first-party evidence URL, note
RAW_CANDIDATES = [
    ("SF001", "A", "https://www.linkedin.com/uas/login", "LinkedIn", "social_media", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://www.linkedin.com/help/linkedin/answer/a1335211/signing-in-and-out-of-your-account?lang=en", "LinkedIn first-party sign-in guidance identifies /uas/login."),
    ("SF002", "A", "https://www.linkedin.com/passwordReset", "LinkedIn", "social_media", "account_recovery", "EN", "recovery", "RECOVERY", "https://www.linkedin.com/help/linkedin/answer/a1382101", "Public recovery route; no recovery request or code submission."),
    ("SF003", "A", "https://github.com/login", "GitHub", "enterprise_services", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://docs.github.com/en/account-and-profile/how-tos/account-management/creating-an-account-on-github", "First-party account guide documents GitHub account entry points."),
    ("SF004", "A", "https://github.com/signup", "GitHub", "enterprise_services", "registration", "EN", "registration", "FORM_OTHER", "https://docs.github.com/en/account-and-profile/how-tos/account-management/creating-an-account-on-github", "Official sign-up route; do not enter an email or create an account."),
    ("SF005", "A", "https://accounts.google.com/", "Google", "email_cloud", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://accounts.google.com/", "Public first-party account sign-in entry point."),
    ("SF006", "A", "https://support.google.com/accounts/answer/7682439", "Google", "email_cloud", "account_recovery_information", "EN", "recovery", "RECOVERY", "https://support.google.com/accounts/answer/7682439", "First-party recovery instructions; guidance page only."),
    ("SF007", "A", "https://iforgot.apple.com/", "Apple", "email_cloud", "account_recovery", "EN", "recovery", "RECOVERY", "https://iforgot.apple.com/", "Public Apple account recovery entry point; no identity or account data entered."),
    ("SF008", "A", "https://support.apple.com/en-us/102656", "Apple", "email_cloud", "account_recovery_information", "EN", "recovery", "RECOVERY", "https://support.apple.com/en-us/102656", "First-party recovery instructions; documentation page."),
    ("SF009", "A", "https://www.vietteltelecom.vn/quen-mat-khau", "Viettel", "telecommunications", "account_recovery", "VI", "recovery", "RECOVERY", "https://www.vietteltelecom.vn/quen-mat-khau", "Official password reset route; OTP/password fields must never be submitted."),
    ("SF010", "A", "https://www.viettel.vn/vx/ho-tro/cau-hoi-thuong-gap", "Viettel", "telecommunications", "support_faq", "VI", "help", "SUPPORT", "https://www.viettel.vn/vx/ho-tro/cau-hoi-thuong-gap", "Official FAQ and public service information."),
    ("SF011", "A", "https://omni.bidv.com.vn/static/bidv/smartbanking-qa/vi.html", "BIDV", "banking", "digital_banking_faq", "VI", "help", "SUPPORT", "https://omni.bidv.com.vn/static/bidv/smartbanking-qa/vi.html", "BIDV-hosted SmartBanking FAQ; static guidance."),
    ("SF012", "A", "https://omni.bidv.com.vn/static/bidv/hdsdib/pages/vi/1-dang-nhap/3-dang-nhap-lan-sau.html", "BIDV", "banking", "digital_banking_instructions", "VI", "help", "SUPPORT", "https://omni.bidv.com.vn/static/bidv/hdsdib/pages/vi/1-dang-nhap/3-dang-nhap-lan-sau.html", "BIDV-hosted user guide; documentation only."),
    ("SF013", "A", "https://techcombank.com/en/personal/digital-services/digital-banking/techcombank-mobile/faq", "Techcombank", "banking", "digital_banking_faq", "EN", "help", "SUPPORT", "https://techcombank.com/en/personal/digital-services/digital-banking/techcombank-mobile/faq", "Official Techcombank FAQ route."),
    ("SF014", "A", "https://help.shopee.vn/portal/4/article/79288", "Shopee", "ecommerce", "account_recovery_information", "VI", "recovery", "RECOVERY", "https://help.shopee.vn/portal/4/article/79288", "First-party help-center forgotten-password article."),
    ("SF015", "A", "https://helpcenter.lazada.vn/s/faq", "Lazada", "ecommerce", "help_center_search", "VI", "help", "SUPPORT", "https://helpcenter.lazada.vn/s/faq", "Official Lazada Help Center with public search/help content."),
    ("SF016", "A", "https://www.traveloka.com/vi-vn/help", "Traveloka", "travel", "help_center", "VI", "help", "SUPPORT", "https://www.traveloka.com/vi-vn/help", "First-party Vietnamese help center."),
    ("SF017", "B", "https://pay.vnpay.vn/?vnp_Locale=vi-VN", "VNPAY", "payment", "payment_information", "VI", "payment_info", "PAYMENT_OR_CHECKOUT", "https://pay.vnpay.vn/?vnp_Locale=vi-VN", "VNPAY public payment-method information; query is a locale selector, not a token."),
    ("SF018", "B", "https://www.thegioididong.com/bao-hanh", "Thegioididong", "ecommerce", "warranty_lookup", "VI", "commerce_lookup", "SEARCH_OR_TRACKING", "https://www.thegioididong.com/bao-hanh", "Official warranty lookup; no phone/IMEI is entered or submitted."),
    ("SF019", "B", "https://www.dienmayxanh.com/bao-hanh", "Dienmayxanh", "ecommerce", "warranty_lookup", "VI", "commerce_lookup", "SEARCH_OR_TRACKING", "https://www.dienmayxanh.com/bao-hanh", "Official warranty lookup; OTP flow is not used."),
    ("SF020", "B", "https://www.vietnamairlines.com/vn/vi/buy-tickets-other-products/booking-and-manage-bookings/book-tickets", "Vietnam Airlines", "travel", "booking_information", "VI", "travel_info", "INFORMATION_OR_LANDING", "https://www.vietnamairlines.com/vn/vi/buy-tickets-other-products/booking-and-manage-bookings/book-tickets", "Official booking instructions; do not start booking or provide passenger details."),
    ("SF021", "B", "https://www.vietnamairlines.com/vn/en/support/faq", "Vietnam Airlines", "travel", "support_faq", "EN", "help", "SUPPORT", "https://www.vietnamairlines.com/vn/en/support/faq", "First-party FAQ page."),
    ("SF022", "B", "https://vnpost.vn/vi/ho-tro", "Vietnam Post", "logistics", "support_faq", "VI", "help", "SUPPORT", "https://vnpost.vn/vi/ho-tro", "Official support route; avoid tracking route if it presents CAPTCHA."),
    ("SF023", "B", "https://tuyensinh.moet.gov.vn/ts/", "MOET", "government_education", "admissions_search", "VI", "gov_search", "SEARCH_OR_TRACKING", "https://tuyensinh.moet.gov.vn/ts/", "Official Ministry of Education admissions portal; no application data entered."),
    ("SF024", "B", "https://vpcp.dichvucong.gov.vn/p/home/dvc-gioi-thieu.html", "National Public Service Portal", "government", "public_service_information", "VI", "gov_info", "INFORMATION_OR_LANDING", "https://vpcp.dichvucong.gov.vn/p/home/dvc-gioi-thieu.html", "Official portal introduction page linked by Government Office."),
    ("SF025", "B", "https://dichvucong.moit.gov.vn/FAQ.aspx", "MOIT", "government", "public_service_faq", "VI", "gov_info", "SUPPORT", "https://dichvucong.moit.gov.vn/FAQ.aspx", "Ministry of Industry and Trade public-service FAQ."),
    ("SF026", "B", "https://vnpa.moh.gov.vn/", "MOH Population Authority", "health_information", "public_information", "VI", "gov_info", "INFORMATION_OR_LANDING", "https://vnpa.moh.gov.vn/", "Official population information portal; public content only."),
    ("SF027", "B", "https://tiki.vn/thong-tin/privacy-policy", "Tiki", "ecommerce", "privacy_information", "VI", "legal_info", "INFORMATION_OR_LANDING", "https://tiki.vn/thong-tin/privacy-policy", "First-party privacy information page; static policy content."),
    ("SF028", "B", "https://www.vietteltelecom.vn/index.php/ho-tro-khach-hang", "Viettel", "telecommunications", "customer_support", "VI", "help", "SUPPORT", "https://www.vietteltelecom.vn/index.php/ho-tro-khach-hang", "Official customer support route; different purpose from recovery."),
    ("SF029", "C", "https://support.microsoft.com/en-us/accounts-billing/manage/how-to-sign-in-to-a-microsoft-account", "Microsoft", "email_cloud", "sign_in_information", "EN", "help", "SUPPORT", "https://support.microsoft.com/en-us/accounts-billing/manage/how-to-sign-in-to-a-microsoft-account", "First-party sign-in instructions; no account session opened."),
    ("SF030", "C", "https://support.microsoft.com/en-us/accounts-billing/manage/help-with-the-microsoft-account-recovery-form", "Microsoft", "email_cloud", "account_recovery_information", "EN", "recovery", "RECOVERY", "https://support.microsoft.com/en-us/accounts-billing/manage/help-with-the-microsoft-account-recovery-form", "First-party recovery instructions; no recovery submission."),
    ("SF031", "C", "https://help.shopee.vn/portal/4/article/153169", "Shopee", "ecommerce", "account_access_support", "VI", "help", "SUPPORT", "https://help.shopee.vn/portal/4/article/153169", "First-party help article for unable-to-login support."),
    ("SF032", "C", "https://help.shopee.vn/portal/4/article/85573", "Shopee", "ecommerce", "official_channel_information", "VI", "help", "SUPPORT", "https://help.shopee.vn/portal/4/article/85573", "First-party official-channel information page."),
    ("SF033", "C", "https://www.traveloka.com/en-vn/help", "Traveloka", "travel", "help_center", "EN", "help", "SUPPORT", "https://www.traveloka.com/en-vn/help", "First-party English help center; locale variant."),
    ("SF034", "C", "https://www.traveloka.com/en-vn/termsandconditions", "Traveloka", "travel", "terms_information", "EN", "legal_info", "INFORMATION_OR_LANDING", "https://www.traveloka.com/en-vn/termsandconditions", "First-party terms page identifies operator and service terms."),
    ("SF035", "C", "https://www.vietnamairlines.com/go/en/buy-tickets-other-products/booking-and-manage-bookings/voluntary-refund-rebook/booking-cancellation-instructions", "Vietnam Airlines", "travel", "booking_cancellation_information", "EN", "travel_info", "INFORMATION_OR_LANDING", "https://www.vietnamairlines.com/go/en/buy-tickets-other-products/booking-and-manage-bookings/voluntary-refund-rebook/booking-cancellation-instructions", "Official booking cancellation instructions."),
    ("SF036", "C", "https://vnua.edu.vn/thongtinTS", "Vietnam National University of Agriculture", "education", "admissions_information", "VI", "edu_info", "INFORMATION_OR_LANDING", "https://vnua.edu.vn/thongtinTS", "Official university admissions information; not the application form."),
    ("SF037", "C", "https://vnua.edu.vn/thong-bao/thong-bao-tuyen-sinh-dai-hoc-he-chinh-quy-nam-2026-58723", "Vietnam National University of Agriculture", "education", "admissions_notice", "VI", "edu_info", "INFORMATION_OR_LANDING", "https://vnua.edu.vn/thong-bao/thong-bao-tuyen-sinh-dai-hoc-he-chinh-quy-nam-2026-58723", "Official 2026 admissions notice; information page."),
    ("SF038", "C", "https://www.vietteltelecom.vn/vx/", "Viettel", "telecommunications", "service_information", "VI", "telecom_info", "INFORMATION_OR_LANDING", "https://www.vietteltelecom.vn/vx/", "Official service information page; homepage functionality may change."),
    ("SF039", "C", "https://techcombank.com/ho-tro", "Techcombank", "banking", "customer_support", "VI", "help", "SUPPORT", "https://techcombank.com/ho-tro", "Official support information route."),
    ("SF040", "C", "https://www.vietnamairlines.com/vn/en/buy-tickets-other-products/booking-and-manage-bookings", "Vietnam Airlines", "travel", "booking_information", "EN", "travel_info", "INFORMATION_OR_LANDING", "https://www.vietnamairlines.com/vn/en/buy-tickets-other-products/booking-and-manage-bookings", "Official English booking information; do not create a booking."),
    ("SF041", "B", "https://www.topcv.vn/viec-lam/", "TopCV", "recruitment", "job_search", "VI", "recruitment_search", "SEARCH_OR_TRACKING", "https://www.topcv.vn/viec-lam/", "TopCV first-party job-search page; no job application or personal data entry."),
    ("SF042", "C", "https://en.help.roblox.com/hc/en-us/articles/360000495826-Logging-In-with-Your-Email", "Roblox", "gaming", "login_information", "EN", "help", "SUPPORT", "https://en.help.roblox.com/hc/en-us/articles/360000495826-Logging-In-with-Your-Email", "Roblox first-party static login guidance; support information only, no account interaction."),
    ("SF043", "C", "https://en.help.roblox.com/hc/en-us/sections/360006042711-Logging-In", "Roblox", "gaming", "login_support_index", "EN", "help", "SUPPORT", "https://en.help.roblox.com/hc/en-us/sections/360006042711-Logging-In", "Roblox first-party support index; static public content, no account interaction."),
    ("SF044", "A", "https://login.live.com/", "Microsoft", "email_cloud", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://support.microsoft.com/en-us/accounts-billing/manage/how-to-sign-in-to-a-microsoft-account", "Microsoft's first-party sign-in guide directs personal-account users to account.microsoft.com and documents the public sign-in flow."),
    ("SF045", "A", "https://account.live.com/password/reset", "Microsoft", "email_cloud", "account_recovery", "EN", "recovery", "RECOVERY", "https://support.microsoft.com/en-us/accounts-billing/manage/reset-a-forgotten-microsoft-account-password", "Official Microsoft password-reset entry point; no identifier or reset request will be submitted."),
    ("SF046", "A", "https://account.apple.com/", "Apple", "email_cloud", "account_management_login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://support.apple.com/en-us/111001", "Apple Support identifies the Apple Account website as the public account sign-in and management entry point."),
    ("SF047", "C", "https://digprjsurvey.amazon.com/csad/help/node/GSD587LKW72HKU2V", "Amazon", "ecommerce", "customer_support_account", "EN", "help", "SUPPORT", "https://digprjsurvey.amazon.com/csad/help/node/GSD587LKW72HKU2V", "Amazon Customer Service page covering orders, returns and account Login & security."),
    ("SF049", "A", "https://www.dropbox.com/login", "Dropbox", "email_cloud", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://help.dropbox.com/account-access/sign-in-out?fallback=true", "Dropbox Help directs users to dropbox.com and its Login entry point; direct official route title is Login or Sign Up."),
    ("SF050", "B", "https://help.dropbox.com/account-access/issues", "Dropbox", "email_cloud", "account_access_support", "EN", "help", "SUPPORT", "https://help.dropbox.com/account-access/issues", "First-party guide for login failures and account access options; informational page."),
    ("SF051", "B", "https://account.adobe.com/", "Adobe", "enterprise_services", "account_management_login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://helpx.adobe.com/account/individual/sign-in-and-security/security-and-recovery/cant-sign-in-to-adobe-account.html", "Adobe Help directs account recovery and sign-in support to account.adobe.com; official account shell is public and JavaScript-rendered."),
    ("SF052", "B", "https://helpx.adobe.com/account/individual/sign-in-and-security/security-and-recovery/cant-sign-in-to-adobe-account.html", "Adobe", "enterprise_services", "account_access_support", "EN", "help", "SUPPORT", "https://helpx.adobe.com/account/individual/sign-in-and-security/security-and-recovery/cant-sign-in-to-adobe-account.html", "First-party troubleshooting page for sign-in, password reset and verification-code issues."),
    ("SF053", "B", "https://discord.com/login", "Discord", "social_media", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://support.discord.com/hc/en-us/articles/360057027354-How-to-Log-In-to-your-Discord-Account", "Discord Help explicitly documents discord.com/login and the public sign-in flow; UI requires JavaScript."),
    ("SF054", "B", "https://support.discord.com/hc/en-us/articles/360057027354-How-to-Log-In-to-your-Discord-Account", "Discord", "social_media", "login_information", "EN", "help", "SUPPORT", "https://support.discord.com/hc/en-us/articles/360057027354-How-to-Log-In-to-your-Discord-Account", "Static first-party login guidance; no credentials or QR approval are used."),
    ("SF055", "A", "https://www.reddit.com/login/", "Reddit", "social_media", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://support.reddithelp.com/hc/en-us/articles/28620245447572-How-do-I-log-in-and-out-of-my-Reddit-account", "Reddit Help describes the public Log In flow; direct route exposes username/password, recovery and sign-up UI."),
    ("SF056", "B", "https://support.reddithelp.com/hc/en-us/articles/205240005-How-do-I-log-in-to-Reddit-if-I-forgot-my-password", "Reddit", "social_media", "account_recovery_information", "EN", "recovery", "RECOVERY", "https://support.reddithelp.com/hc/en-us/articles/205240005-How-do-I-log-in-to-Reddit-if-I-forgot-my-password", "First-party password-recovery instructions; static support content."),
    ("SF057", "A", "https://www.roblox.com/login", "Roblox", "gaming", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://en.help.roblox.com/hc/en-us/articles/203313450-Mobile-Logging-In-and-Out", "Roblox Support directs browser users to roblox.com to log in; direct route is an official JavaScript app shell."),
    ("SF058", "A", "https://help.steampowered.com/en/login", "Steam", "gaming", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://help.steampowered.com/en/login", "Direct Steam Support route displays account-name and password fields, recovery help and account creation."),
    ("SF060", "B", "https://www.canva.com/login/", "Canva", "enterprise_services", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://www.canva.com/help/sign-up-log-in/", "Canva Help documents the sign-in page; public route offers Google, Facebook and email continuation."),
    ("SF061", "A", "https://zoom.us/signin", "Zoom", "enterprise_services", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://support.zoom.com/hc/en/article?id=zm_kb&sysparm_article=KB0058317", "Zoom Help identifies zoom.us/signin as the official web-portal sign-in route."),
    ("SF062", "B", "https://zoom.us/forgot_password", "Zoom", "enterprise_services", "account_recovery", "EN", "recovery", "RECOVERY", "https://support.zoom.com/hc/en/article?id=zm_kb&sysparm_article=KB0062436", "Zoom Help documents the password-reset URL; do not enter an email/phone or request a code."),
    ("SF063", "B", "https://www.notion.com/login", "Notion", "enterprise_services", "login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://www.notion.com/help/log-in-and-out", "Notion Help documents its login methods; the public route redirects to app.notion.com/login."),
    ("SF064", "B", "https://www.notion.com/help/cant-log-in", "Notion", "enterprise_services", "account_access_support", "EN", "help", "SUPPORT", "https://www.notion.com/help/cant-log-in", "First-party login troubleshooting and recovery guidance; static support content."),
    ("SF065", "B", "https://www.topcv.vn/sign-up", "TopCV", "recruitment", "registration", "VI", "registration", "FORM_OTHER", "https://www.topcv.vn/sign-up", "Official registration page exposes name, email and password fields; no account is created and no data is entered."),
    ("SF066", "A", "https://booking.vietjetair.com/userprofilelogin.aspx?lang=en", "Vietjet Air", "travel", "member_login", "EN", "credential", "LOGIN_OR_CREDENTIAL", "https://newweb.vietjetair.com/en/pages/members-1601279205288", "Vietjet's official Members page links to this booking-domain member-login route."),
    ("SF067", "B", "https://www.vietcombank.com.vn/vi-VN/KHCN/Lien-he-va-Ho-tro/Danh-sach-cau-hoi-theo-chu-de-Ngan-hang-so---Content", "Vietcombank", "banking", "digital_banking_faq", "VI", "help", "SUPPORT", "https://www.vietcombank.com.vn/vi-VN/KHCN/Lien-he-va-Ho-tro/Danh-sach-cau-hoi-theo-chu-de-Ngan-hang-so---Content", "Official FAQ explains VCB Digibank access and login steps; no banking session is opened."),
    ("SF068", "B", "https://zalopay.vn/hoi-dap", "ZaloPay", "payment", "account_support_faq", "VI", "help", "SUPPORT", "https://zalopay.vn/hoi-dap", "Official help center covers account access, registration and recovery; no OTP or payment flow."),
    ("SF069", "B", "https://www.momo.vn/hoi-dap/cach-lay-lai-mat-khau", "MoMo", "payment", "account_recovery_information", "VI", "recovery", "RECOVERY", "https://www.momo.vn/hoi-dap/cach-lay-lai-mat-khau", "Official password-recovery instructions describe the app flow; no identity data or OTP is entered."),
    ("SF070", "B", "https://www.momo.vn/hoi-dap", "MoMo", "payment", "account_support_faq", "VI", "help", "SUPPORT", "https://www.momo.vn/hoi-dap", "Official FAQ covers account security, login and recovery across multiple help categories."),
    ("SF071", "B", "https://fptshop.com.vn/kiem-tra-bao-hanh?tab=thong-tin-bao-hanh", "FPT Shop", "retail", "warranty_lookup", "VI", "commerce_lookup", "SEARCH_OR_TRACKING", "https://fptshop.com.vn/kiem-tra-bao-hanh?tab=thong-tin-bao-hanh", "Official warranty lookup has an IMEI/serial input; capture the public page only and do not enter or submit a value."),
    ("SF072", "C", "https://baohiemxahoi.gov.vn/gioithieu/Pages/gioi-thieu-chung.aspx?CateID=0&ItemID=15723", "Vietnam Social Security", "government", "public_service_information", "VI", "gov_info", "INFORMATION_OR_LANDING", "https://baohiemxahoi.gov.vn/gioithieu/Pages/gioi-thieu-chung.aspx?CateID=0&ItemID=15723", "Official overview of the VssID social-security service; public information only."),
    ("SF073", "C", "https://vnexpress.net/", "VnExpress", "news_media", "news_homepage", "VI", "news", "INFORMATION_OR_LANDING", "https://vnexpress.net/", "Official Vietnamese news homepage; non-authenticated editorial content."),
    ("SF074", "C", "https://tuoitre.vn/", "Tuoi Tre Online", "news_media", "news_homepage", "VI", "news", "INFORMATION_OR_LANDING", "https://tuoitre.vn/", "Official Vietnamese news homepage; non-authenticated editorial content."),
    ("SF075", "C", "https://metrohanoi.vn/en/afc-tickets/gia-ve-cac-tuyen-metro-1/", "Hanoi Metro", "transport", "fare_information", "EN", "travel_info", "INFORMATION_OR_LANDING", "https://metrohanoi.vn/en/afc-tickets/gia-ve-cac-tuyen-metro-1/", "Official Hanoi Metro fare information in English; static public content."),
    ("SF076", "C", "https://vr.com.vn/", "Vietnam National Railway Group", "transport", "transport_homepage", "VI", "travel_info", "INFORMATION_OR_LANDING", "https://vr.com.vn/", "Official national railway group page with public railway services and station lookup."),
    ("SF077", "C", "https://www.vr.com.vn/en/online-ticket.html", "Vietnam National Railway Group", "transport", "ticket_information", "EN", "travel_info", "INFORMATION_OR_LANDING", "https://www.vr.com.vn/en/online-ticket.html", "Official English information page for online tickets; no itinerary or passenger data is entered."),
]

DEFERRED = [
    ("DF001", "BLOCKED", "https://www.facebook.com/login.php/", "Meta/Facebook", "social_media", "login", "EN", "Facebook page was temporarily blocked during public-source research; no retries planned.", "https://www.facebook.com/login.php/"),
    ("DF002", "BLOCKED", "https://www.instagram.com/accounts/login/", "Instagram", "social_media", "login", "EN", "Research browser could not access the route; do not retry around a block.", "https://www.instagram.com/accounts/login/"),
    ("DF003", "DEFERRED", "https://www.netflix.com/login", "Netflix", "streaming", "login", "EN", "reCAPTCHA was visible; excluded from pilot and no CAPTCHA will be bypassed.", "https://www.netflix.com/login"),
    ("DF004", "DEFERRED", "https://shopee.vn/buyer/login", "Shopee", "ecommerce", "login", "VI", "Route was JavaScript-dependent; use static help-center candidates first.", "https://shopee.vn/buyer/login"),
    ("DF005", "DEFERRED", "https://vnpost.vn/", "Vietnam Post", "logistics", "tracking", "VI", "Homepage tracking area includes CAPTCHA; choose public support page instead.", "https://vnpost.vn/"),
    ("DF006", "DEFERRED", "https://dangkyxettuyen.vnua.edu.vn/#/dkxettuyen", "Vietnam National University of Agriculture", "education", "admission_application", "VI", "Officially linked application route may collect personal data; information pages chosen instead.", "https://vnua.edu.vn/thongtinTS"),
    ("DF007", "DEFERRED", "https://smartbanking.bidv.com.vn/", "BIDV", "banking", "login", "VI", "Official endpoint documented, but login route was not opened; retain FAQ/guide candidates.", "https://omni.bidv.com.vn/static/bidv/smartbanking-qa/vi.html"),
    ("DF008", "DEFERRED", "https://www.paypal.com/signin", "PayPal", "payment", "login", "EN", "Page behavior appeared session-specific during research; no session or sign-in action.", "https://www.paypal.com/signin"),
    ("DF009", "DEFERRED", "https://accounts.spotify.com/en/login", "Spotify", "streaming", "login", "EN", "Spotify's public login route was verified, but it presents reCAPTCHA; retain as deferred and do not capture or bypass.", "https://accounts.spotify.com/en/login"),
]

UNVERIFIED = [
    ("UF001", "NEEDS_VERIFICATION", "https://www.amazon.com/ap/signin", "Amazon", "ecommerce", "login", "EN", "Amazon first-party help confirms its sign-in function, but exact endpoint access could not be independently confirmed in source review.", "https://digprjsurvey.amazon.com/csad/help/node/GAM5QWMWMTFCHEQT"),
]

MARKET_OVERRIDES = {
    "SF047": "US", "UF001": "US", "DF008": "US", "DF009": "GLOBAL",
    "SF065": "VIETNAM", "SF066": "VIETNAM", "SF067": "VIETNAM", "SF068": "VIETNAM",
    "SF069": "VIETNAM", "SF070": "VIETNAM", "SF071": "VIETNAM", "SF072": "VIETNAM",
    "SF073": "VIETNAM", "SF074": "VIETNAM", "SF075": "VIETNAM", "SF076": "VIETNAM", "SF077": "VIETNAM",
}

MASTER_FIELDS = [
    "slot_id", "dataset_tier", "candidate_id", "proposed_url", "expected_final_url",
    "registered_domain", "hostname", "brand", "industry", "page_function",
    "expected_language", "expected_form_type", "expected_password_input", "expected_url_length",
    "matched_phishing_ids", "matching_reason", "verification_status", "verification_evidence",
    "verification_checked_at", "access_status", "capture_feasibility", "capture_priority",
    "duplicate_risk", "template_family", "provisional_template_group", "confidence",
    "confidence_basis", "expected_language_basis", "template_group_basis",
    "country_market", "authentication_relevance", "official_source_evidence",
    "source_evidence_type", "candidate_disposition",
    "collection_status", "review_status", "slot_status", "notes",
]
CANDIDATE_FIELDS = [
    "candidate_id", "proposed_url", "expected_final_url", "registered_domain", "hostname",
    "brand", "industry", "page_function", "expected_language", "expected_form_type",
    "expected_password_input", "expected_url_length", "matched_phishing_ids", "matching_reason",
    "verification_status", "verification_evidence", "verification_checked_at", "access_status",
    "capture_feasibility", "capture_priority", "duplicate_risk", "template_family",
    "provisional_template_group", "confidence", "slot_tier", "candidate_state", "notes",
    "confidence_basis", "expected_language_basis", "template_group_basis",
    "country_market", "authentication_relevance", "official_source_evidence",
    "source_evidence_type", "candidate_disposition",
]
# Expanded pilot: 18 verified routes across 18 registered domains. The two
# prior blocks remain audit-only and are never fetched again.
PILOT_IDS = [
    "SF005", "SF002", "SF009", "SF011", "SF014", "SF015", "SF016", "SF017",
    "SF020", "SF023", "SF044", "SF003", "SF049", "SF053", "SF055", "SF060",
    "SF061", "SF063",
]
BLOCKED_PILOT_IDS = ["DF001", "DF002"]
PILOT_EXTRA_FIELDS = [
    "capture_run_id", "navigation_status", "final_url_host_path", "technical_qc_status",
    "artifact_completeness", "artifact_file_count", "observed_language", "observed_form_count",
    "observed_input_count", "observed_password_field_count", "observed_input_type_counts",
    "observed_url_length", "html_sha256", "dom_sha256", "text_sha256", "screenshot_sha256",
    "duplicate_notes", "qc_notes",
]


def registered_domain(host: str) -> str:
    host = (host or "").lower().rstrip(".")
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    suffix2 = ".".join(parts[-2:])
    if suffix2 in {"com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "co.uk", "com.au"}:
        return ".".join(parts[-3:]) if len(parts) >= 3 else host
    return suffix2


def candidate_base(raw):
    candidate_id, tier, url, brand, industry, function, language, group, bucket, evidence, note = raw
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    auth_relevance = authentication_relevance(function)
    return {
        "candidate_id": candidate_id,
        "dataset_tier": tier,
        "proposed_url": url,
        "expected_final_url": "UNKNOWN_NOT_CHECKED",
        "registered_domain": registered_domain(host),
        "hostname": host,
        "brand": brand,
        "industry": industry,
        "page_function": function,
        "expected_language": language,
        "expected_language_basis": "URL_LOCALE_OR_FIRST_PARTY_PAGE_LANGUAGE_EXPECTATION_NOT_OBSERVED",
        "expected_form_type": "UNKNOWN_NOT_CAPTURED",
        "expected_password_input": "UNKNOWN_NOT_CAPTURED",
        "expected_url_length": len(url),
        "matched_phishing_ids": "",
        "matching_reason": "",
        "verification_status": "VERIFIED_FUNCTION",
        "verification_evidence": f"{evidence} | checked {CHECKED}; first-party source; no submission or capture",
        "verification_checked_at": CHECKED,
        "access_status": "PUBLIC_ROUTE_RESEARCHED; NOT_PLAYWRIGHT_CAPTURED",
        "capture_feasibility": "UNTESTED; STOP_IF_LOGIN_SUBMISSION_CAPTCHA_OR_ANTI_BOT_REQUIRED",
        "capture_priority": "P1" if tier == "A" else "P2" if tier == "B" else "P3",
        "duplicate_risk": "UNKNOWN_TEMPLATE; COMPARE_HTML_DOM_SCREENSHOT_AFTER_CAPTURE",
        "template_family": "UNKNOWN_PRECAPTURE",
        "provisional_template_group": group,
        "confidence": 0.90,
        "confidence_basis": "SOURCE_AND_FUNCTION_VERIFICATION_ONLY_NOT_SAFE_LABEL_CONFIDENCE",
        "template_group_basis": "PROVISIONAL_PAGE_FUNCTION_GROUP_NOT_OBSERVED_HTML_TEMPLATE",
        "country_market": market_for(candidate_id, host),
        "authentication_relevance": auth_relevance,
        "official_source_evidence": evidence,
        "source_evidence_type": "FIRST_PARTY_PAGE_OR_ROUTE" if evidence.rstrip("/") == url.rstrip("/") else "FIRST_PARTY_HELP_OR_GUIDANCE",
        "candidate_disposition": "VERIFIED",
        "notes": note + " This is a source/function candidate, not an approved SAFE label.",
        "_match_bucket": bucket,
    }


def market_for(candidate_id, host):
    if candidate_id in MARKET_OVERRIDES:
        return MARKET_OVERRIDES[candidate_id]
    return "VIETNAM" if host.lower().endswith(".vn") else "GLOBAL"


def authentication_relevance(function):
    normalized = function.lower()
    if normalized in {"login", "member_login", "account_management_login"}:
        return "DIRECT_AUTHENTICATION"
    if "recovery" in normalized:
        return "ACCOUNT_RECOVERY"
    if "registration" in normalized:
        return "ACCOUNT_CREATION"
    if "login" in normalized:
        return "ACCOUNT_ACCESS_GUIDANCE"
    if "account" in normalized:
        return "ACCOUNT_ACCESS_SUPPORT"
    return "NONE"


def write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    profile = json.loads((OUT / "safe_feature_targets.json").read_text(encoding="utf-8"))
    prior_candidates = {}
    candidate_path = OUT / "safe_verified_candidates.csv"
    if candidate_path.exists():
        try:
            with candidate_path.open("r", encoding="utf-8-sig", newline="") as stream:
                prior_candidates = {row.get("candidate_id", ""): row for row in csv.DictReader(stream)}
        except (OSError, csv.Error):
            prior_candidates = {}
    phishing_by_bucket = {}
    for sample in profile["sample_profiles"]:
        bucket = sample["form_features"]["purpose"]
        phishing_by_bucket.setdefault(bucket, []).append(str(sample["sample_id"]))
    candidates = [candidate_base(row) for row in RAW_CANDIDATES]
    for candidate in candidates:
        previous = prior_candidates.get(candidate["candidate_id"], {})
        if previous.get("capture_feasibility", "").startswith("PILOT_CAPTURE:"):
            for field in ("access_status", "capture_feasibility", "duplicate_risk"):
                if previous.get(field):
                    candidate[field] = previous[field]
        matches = phishing_by_bucket.get(candidate["_match_bucket"], [])
        candidate["matched_phishing_ids"] = ",".join(matches[:3]) if matches else "UNKNOWN_NO_OBSERVED_FUNCTION_MATCH"
        candidate["matching_reason"] = (
            f"Function-group reference to P IDs {candidate['matched_phishing_ids']}; "
            "IDs come from current inferred page-function group only. No one-to-one or same-brand claim; "
            "SAFE form/language/layout features remain UNKNOWN until capture."
        )
    seen_urls = {}
    for candidate in candidates:
        parsed, host = urlsplit(candidate["proposed_url"]), candidate["hostname"]
        canonical = (parsed.scheme.lower(), host.lower(), parsed.port, parsed.path.rstrip("/") or "/", parsed.query)
        if canonical in seen_urls:
            previous = seen_urls[canonical]
            candidate["candidate_disposition"] = "DUPLICATE"
            candidate["verification_status"] = "REJECTED"
            candidate["notes"] = f"Duplicate route of {previous}; excluded from collection slots. This is not a SAFE label."
        else:
            seen_urls[canonical] = candidate["candidate_id"]
    candidates_out = []
    for item in candidates:
        candidate_state = "DUPLICATE" if item["candidate_disposition"] == "DUPLICATE" else "ASSIGNED_CANDIDATE"
        candidates_out.append({**item, "slot_tier": item["dataset_tier"], "candidate_state": candidate_state})
    for cand_id, status, url, brand, industry, function, language, reason, evidence in DEFERRED:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        candidates_out.append({
            "candidate_id": cand_id, "proposed_url": url, "expected_final_url": "UNKNOWN_NOT_CHECKED",
            "registered_domain": registered_domain(host), "hostname": host, "brand": brand,
            "industry": industry, "page_function": function, "expected_language": language,
            "expected_form_type": "UNKNOWN_NOT_CAPTURED", "expected_password_input": "UNKNOWN_NOT_CAPTURED",
            "expected_language_basis": "URL_LOCALE_OR_FIRST_PARTY_PAGE_LANGUAGE_EXPECTATION_NOT_OBSERVED",
            "expected_url_length": len(url), "matched_phishing_ids": "",
            "matching_reason": "No current matching assignment; status is not eligible for collection.",
            "verification_status": status,
            "verification_evidence": f"{evidence} | checked {CHECKED}; first-party route/source; outcome: {reason}",
            "verification_checked_at": CHECKED, "access_status": "RESEARCH_ONLY; NOT_CAPTURED",
            "capture_feasibility": "NOT_ELIGIBLE_PENDING_REVIEW", "capture_priority": "HOLD",
            "duplicate_risk": "UNKNOWN_TEMPLATE", "template_family": "UNKNOWN_PRECAPTURE",
            "provisional_template_group": "UNKNOWN", "confidence": 0.80,
            "confidence_basis": "SOURCE_STATUS_ONLY_NOT_SAFE_LABEL_CONFIDENCE",
            "template_group_basis": "UNKNOWN_NOT_CAPTURED",
            "country_market": market_for(cand_id, host),
            "authentication_relevance": authentication_relevance(function),
            "official_source_evidence": evidence,
            "source_evidence_type": "FIRST_PARTY_PAGE_OR_ROUTE" if evidence.rstrip("/") == url.rstrip("/") else "FIRST_PARTY_HELP_OR_GUIDANCE",
            "candidate_disposition": status,
            "slot_tier": "", "candidate_state": status,
            "notes": reason + " This does not constitute a SAFE label.",
        })
    for cand_id, status, url, brand, industry, function, language, reason, evidence in UNVERIFIED:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        candidates_out.append({
            "candidate_id": cand_id, "proposed_url": url, "expected_final_url": "UNKNOWN_NOT_CHECKED",
            "registered_domain": registered_domain(host), "hostname": host, "brand": brand,
            "industry": industry, "page_function": function, "expected_language": language,
            "expected_form_type": "UNKNOWN_NOT_CAPTURED", "expected_password_input": "UNKNOWN_NOT_CAPTURED",
            "expected_language_basis": "URL_LOCALE_OR_FIRST_PARTY_PAGE_LANGUAGE_EXPECTATION_NOT_OBSERVED",
            "expected_url_length": len(url), "matched_phishing_ids": "",
            "matching_reason": "Needs exact-route verification; excluded from master plan and collection.",
            "verification_status": status,
            "verification_evidence": f"{evidence} | checked {CHECKED}; first-party function guidance, exact route not independently confirmed",
            "verification_checked_at": CHECKED, "access_status": "RESEARCH_ONLY; NOT_CAPTURED",
            "capture_feasibility": "NOT_ELIGIBLE_PENDING_ROUTE_VERIFICATION", "capture_priority": "HOLD",
            "duplicate_risk": "UNKNOWN_TEMPLATE", "template_family": "UNKNOWN_PRECAPTURE",
            "provisional_template_group": "UNKNOWN", "confidence": 0.50,
            "confidence_basis": "OFFICIAL_FUNCTION_SOURCE_BUT_EXACT_ROUTE_UNVERIFIED",
            "template_group_basis": "UNKNOWN_NOT_CAPTURED",
            "country_market": market_for(cand_id, host),
            "authentication_relevance": authentication_relevance(function),
            "official_source_evidence": evidence,
            "source_evidence_type": "FIRST_PARTY_HELP_OR_GUIDANCE",
            "candidate_disposition": "UNVERIFIED",
            "slot_tier": "", "candidate_state": "UNVERIFIED",
            "notes": reason + " This is not eligible for a collection slot or SAFE label.",
        })

    # Preserve the requested cumulative structure: each row in B/C is a new
    # addition; a dataset at tier B/C includes all earlier tier additions.
    by_tier = {tier: [c for c in candidates if c["dataset_tier"] == tier and c["candidate_disposition"] == "VERIFIED"] for tier in "ABC"}
    plan_rows = []
    for tier in "ABC":
        for index in range(1, 117):
            slot_id = f"SAFE-{tier}-{index:03d}"
            row = {key: "" for key in MASTER_FIELDS}
            row.update({
                "slot_id": slot_id, "dataset_tier": tier, "expected_final_url": "UNKNOWN_NOT_CHECKED",
                "expected_form_type": "UNKNOWN_NOT_CAPTURED", "expected_password_input": "UNKNOWN_NOT_CAPTURED",
                "expected_language": "UNKNOWN", "expected_url_length": "",
                "verification_status": "NEEDS_VERIFICATION", "verification_checked_at": CHECKED,
                "access_status": "NOT_ACCESSED", "capture_feasibility": "UNASSESSED",
                "capture_priority": "UNASSIGNED", "duplicate_risk": "UNKNOWN",
                "template_family": "UNKNOWN_PRECAPTURE", "provisional_template_group": "UNKNOWN",
                "confidence": "UNKNOWN", "confidence_basis": "NOT_ASSESSED",
                "expected_language_basis": "NOT_OBSERVED", "template_group_basis": "NOT_ASSESSED",
                "country_market": "", "authentication_relevance": "NONE",
                "official_source_evidence": "", "source_evidence_type": "NONE",
                "candidate_disposition": "UNVERIFIED",
                "collection_status": "UNFILLED",
                "review_status": "NOT_REVIEWED", "slot_status": "UNFILLED",
                "notes": "No first-party candidate assigned; do not invent a URL. Slot is not an approved SAFE sample.",
            })
            if index <= len(by_tier[tier]):
                candidate = by_tier[tier][index - 1]
                row.update({k: candidate.get(k, "") for k in MASTER_FIELDS if k not in ("slot_id", "dataset_tier")})
                row.update({
                    "slot_id": slot_id,
                    "dataset_tier": tier,
                    "candidate_id": candidate["candidate_id"],
                    "proposed_url": candidate["proposed_url"],
                    "collection_status": "PLANNED_NOT_CAPTURED",
                    "review_status": "NOT_REVIEWED",
                    "slot_status": "CANDIDATE_ASSIGNED",
                    "notes": candidate["notes"],
                })
            plan_rows.append(row)

    write_csv(OUT / "safe_master_plan_348.csv", MASTER_FIELDS, plan_rows)
    write_csv(OUT / "safe_verified_candidates.csv", CANDIDATE_FIELDS, candidates_out)

    pilot = []
    previous_pilot = {}
    pilot_path = OUT / "safe_pilot_plan.csv"
    if pilot_path.exists():
        try:
            with pilot_path.open("r", encoding="utf-8-sig", newline="") as stream:
                previous_pilot = {row.get("candidate_id", ""): row for row in csv.DictReader(stream)}
        except (OSError, csv.Error):
            previous_pilot = {}
    pilot_goals = {
        "SF005": ("credential sign-in", "Public sign-in shell, locale, visible text and artifact completeness", "May trigger sign-in challenge; never enter an identifier."),
        "SF002": ("account recovery", "Recovery page composition without requesting a reset", "No email/phone or recovery code; stop at any challenge."),
        "SF065": ("registration", "Public registration form structure without entering an email or creating an account", "Never enter personal data or submit account creation."),
        "SF010": ("support", "Vietnamese FAQ content, forms and screenshot completeness", "Do not submit questions or account details."),
        "SF009": ("telecom recovery", "Vietnamese recovery UI and form metadata", "OTP/new-password flow; do not type or submit."),
        "SF011": ("banking support", "Static FAQ page, Vietnamese text, no credential input", "Static content can be template-similar to other help pages."),
        "SF014": ("e-commerce recovery information", "Static recovery instructions and support layout", "Avoid related login route; no account interaction."),
        "SF015": ("help/search", "Help center search and support layout", "Do not enter search terms that identify a person/account."),
        "SF016": ("travel support", "Vietnamese help content, locale, navigation and screenshot", "May contain third-party widgets; inspect provenance."),
        "SF017": ("payment information", "Public payment-method information and URL query handling", "Do not proceed to payment or checkout."),
        "SF018": ("product service lookup", "Public warranty lookup structure and input metadata", "Do not enter a phone number, IMEI or submit a lookup."),
        "SF038": ("service information", "Public telecom service information, language and page structure", "Do not activate or purchase a service."),
        "SF020": ("booking information", "Public booking instructions, page structure and redirect behavior", "Do not start booking or enter passenger details."),
        "SF024": ("public service information", "Government portal introduction content and artifact completeness", "Do not sign in or start a government service transaction."),
        "SF023": ("government admissions search", "Public admissions portal content and search UI", "Do not submit personal/admissions queries or open application forms."),
        "SF044": ("Microsoft sign-in", "Public account sign-in shell, locale and authentication controls", "Do not enter an email, phone number, password or verification code."),
        "SF003": ("GitHub sign-in", "Credential/login shell, visible text and DOM structure", "Do not enter credentials or interact with verification."),
        "SF049": ("Dropbox sign-in", "Sign-in page rendering and artifact completeness", "Do not enter credentials or use third-party sign-in."),
        "SF053": ("Discord sign-in", "JavaScript-rendered login shell and DOM readiness", "Stop on challenge; do not enter credentials or scan a QR code."),
        "SF055": ("Reddit sign-in", "Credential and recovery UI, language and artifact completeness", "Do not enter credentials, request a link or use SSO."),
        "SF060": ("Canva sign-in", "Public login options and rendered page structure", "Do not continue with an identity provider or enter an email."),
        "SF061": ("Zoom sign-in", "Login page controls, visible text and artifact completeness", "Do not enter credentials or follow a verification flow."),
        "SF063": ("Notion sign-in", "Official redirect, public login shell and artifact completeness", "Do not enter an email or continue to an identity provider."),
    }
    candidates_by_id = {row["candidate_id"]: row for row in candidates_out}
    if not 15 <= len(PILOT_IDS) <= 20 or len(set(PILOT_IDS)) != len(PILOT_IDS):
        raise ValueError("pilot must contain 15 to 20 unique capture-eligible candidates")
    pilot_functions = [candidates_by_id[cand_id]["page_function"].lower() for cand_id in PILOT_IDS]
    pilot_domains = {candidates_by_id[cand_id]["registered_domain"] for cand_id in PILOT_IDS}
    required_categories = {
        "login": any("login" in value for value in pilot_functions),
        "recovery": any("recovery" in value for value in pilot_functions),
        "support": any(any(word in value for word in ("support", "faq", "help")) for value in pilot_functions),
        "search": any("search" in value for value in pilot_functions),
        "product_or_service_information": any(any(word in value for word in ("payment", "booking", "warranty", "service_information")) for value in pilot_functions),
    }
    if len(pilot_domains) < 15 or not all(required_categories.values()):
        raise ValueError("expanded pilot must cover requested functions across at least 15 registered domains")
    for seq, cand_id in enumerate(PILOT_IDS, 1):
        item = candidates_by_id[cand_id]
        if item["verification_status"] != "VERIFIED_FUNCTION" or item["candidate_disposition"] != "VERIFIED":
            raise ValueError(f"pilot candidate {cand_id} is not a verified eligible route")
        objective, measure, risk = pilot_goals[cand_id]
        pilot_row = {
            "pilot_order": seq, "candidate_id": cand_id, "proposed_url": item["proposed_url"],
            "registered_domain": item["registered_domain"], "brand": item["brand"],
            "industry": item["industry"], "page_function": item["page_function"],
            "verification_status": item["verification_status"], "verification_evidence": item["verification_evidence"],
            "candidate_disposition": item["candidate_disposition"],
            "country_market": item["country_market"], "expected_language": item["expected_language"],
            "pilot_objective": objective, "measurements": measure,
            "expected_features_not_observed": "UNKNOWN_UNTIL_CAPTURE; infer no form/input/language/visual feature from brand or URL",
            "risk": risk,
            "acceptance_criteria": "Public HTTP(S) page; no login, input, submit, CAPTCHA bypass, anti-bot evasion or transaction; artifacts align to one capture; owner/function evidence retained; QC pass.",
            "stop_or_exclude_if": "Challenge/CAPTCHA/anti-bot appears; login or personal data is required; redirect leaves documented official scope; content is blank/error; capture would require interaction.",
            "capture_status": "NOT_STARTED_REQUIRES_APPROVAL",
            "label_status": "NOT_REVIEWED_NOT_SAFE_APPROVED",
        }
        old = previous_pilot.get(cand_id, {})
        if old.get("capture_status") not in {"", "NOT_STARTED_REQUIRES_APPROVAL"}:
            pilot_row["capture_status"] = old.get("capture_status", pilot_row["capture_status"])
        if old.get("label_status"):
            pilot_row["label_status"] = old["label_status"]
        for field in PILOT_EXTRA_FIELDS:
            if old.get(field):
                pilot_row[field] = old[field]
        pilot.append(pilot_row)

    for seq, cand_id in enumerate(BLOCKED_PILOT_IDS, start=len(pilot) + 1):
        item = candidates_by_id[cand_id]
        pilot.append({
            "pilot_order": seq, "candidate_id": cand_id, "proposed_url": item["proposed_url"],
            "registered_domain": item["registered_domain"], "brand": item["brand"],
            "industry": item["industry"], "page_function": item["page_function"],
            "verification_status": item["verification_status"], "verification_evidence": item["verification_evidence"],
            "candidate_disposition": item["candidate_disposition"],
            "country_market": item["country_market"], "expected_language": item["expected_language"],
            "pilot_objective": "Blocked route audit; no further request",
            "measurements": "Record prior block disposition only; no capture",
            "expected_features_not_observed": "NOT_CAPTURED_BLOCKED",
            "risk": "Previously blocked during source review.",
            "acceptance_criteria": "Audit-only row; no request or retry.",
            "stop_or_exclude_if": "Already BLOCKED; do not retry or work around the block.",
            "capture_status": "BLOCKED_NO_RETRY",
            "label_status": "NOT_REVIEWED_NOT_SAFE_APPROVED",
        })

    pilot_fields = list(pilot[0]) + PILOT_EXTRA_FIELDS
    write_csv(OUT / "safe_pilot_plan.csv", pilot_fields, pilot)

    return plan_rows, candidates_out, pilot


if __name__ == "__main__":
    rows, candidates, pilot = main()
    by_tier = {tier: sum(r["slot_status"] == "CANDIDATE_ASSIGNED" for r in rows if r["dataset_tier"] == tier) for tier in "ABC"}
    print(json.dumps({"manifest": str(OUT / "safe_master_plan_348.csv"), "candidate_rows": len(candidates),
                      "verified_assigned_by_tier": by_tier, "pilot": len(pilot)}, indent=2))
