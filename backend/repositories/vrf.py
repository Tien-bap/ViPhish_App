"""Vietnam relevance on persisted evidence; reference checks are not user truth."""
import hashlib,json,re,unicodedata
from html.parser import HTMLParser
from pathlib import Path
from backend.paths import DATA_ROOT
from backend.repositories.cqf import _matches

ENGINE_REVISION='vrf-targeting-v5-content-only'
STAGE='VIETNAM'
DECISIONS=frozenset({'VN_RELEVANT','NOT_VN_RELEVANT','UNKNOWN'})
SETTINGS_PATH=DATA_ROOT/'experiments/vietnam_relevance/vrf_settings.json'
RULES=tuple(json.loads(Path(__file__).with_name('vrf_rules.json').read_text()))
ENTITIES=tuple(json.loads(Path(__file__).with_name('vrf_entities.json').read_text()))
PLATFORMS=tuple(json.loads(Path(__file__).with_name('vrf_platforms.json').read_text()))
RULESET_FINGERPRINT=hashlib.sha256(json.dumps({'rules':RULES,'entities':ENTITIES,'platforms':PLATFORMS},ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def norm(value):return ' '.join(unicodedata.normalize('NFC',value if isinstance(value,str) else '').casefold().split())
class IdentityParser(HTMLParser):
    def __init__(self):super().__init__();self.lang='';self.locale='';self.page_type='';self.in_heading=False;self.headings=[];self.password_fields=0;self.email_fields=0;self.form_count=0;self.in_form=False;self.button_text=[];self.in_button=False
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag=='html':self.lang=(attrs.get('lang') or '').lower()
        if tag=='meta' and (attrs.get('property') or '').lower()=='og:locale':self.locale=(attrs.get('content') or '').lower()
        if tag=='meta' and (attrs.get('property') or '').lower()=='og:type':self.page_type=(attrs.get('content') or '').lower()
        if tag=='h1':self.in_heading=True
        if tag=='form':self.form_count+=1;self.in_form=True
        if tag=='input':
            kind=(attrs.get('type') or '').lower();name=(attrs.get('name') or '').lower();autocomplete=(attrs.get('autocomplete') or '').lower()
            if kind=='password' or 'password' in name or 'password' in autocomplete:self.password_fields+=1
            if kind=='email' or 'email' in name or 'email' in autocomplete or 'username' in name or 'username' in autocomplete or 'identifier' in name:self.email_fields+=1
        if tag=='button':self.in_button=True
    def handle_endtag(self,tag):
        if tag=='h1':self.in_heading=False
        if tag=='form':self.in_form=False
        if tag=='button':self.in_button=False
    def handle_data(self,data):
        if self.in_heading:self.headings.append(data)
        if self.in_button:self.button_text.append(data)

def contains(text,phrase):
    return bool(re.search(r'(?<!\w)'+re.escape(phrase)+r'(?!\w)',text))

SECTOR_TERMS={
 'banking':('banking','bank account','personal banking','business banking','ngân hàng'),
 'payment':('wallet','payment','money transfer','ví điện tử','thanh toán'),
 'telecom':('telecommunications','mobile data','internet','sim','viễn thông'),
 'commerce':('shopping','retail','products','dairy','mua sắm','sản phẩm'),
 'technology':('technology','it services','software','education','telecommunications','công nghệ'),
 'travel':('flight','booking','airline','check-in','vé máy bay'),
 'logistics':('parcel','postal','logistics','shipment','shipping','bưu điện'),
 'education':('university','study','programs','campus','education','đại học'),
 'government':('government','ministry','public services','chính phủ','dịch vụ công'),
}
UNACCENTED=('dang nhap','dang ky','mat khau','tai khoan','thanh toan','lien he','san pham','dich vu','khach hang','gio hang','don hang','van chuyen')
VI_CONTENT_MARKERS=('là','và','của','cho','trong','không','các','một','người','được','với','những','này','để','trên','từ','đã','sẽ','về','tại','khi','có','bằng','vào','như','theo','nếu','hãy','cách','qua','nội','dung','từng','bước','giữa','hoặc','thực','hiện','sử','dụng','hướng','dẫn')
VI_ACCENT_MARKERS=tuple(p for p in VI_CONTENT_MARKERS if any(c in p for c in 'ăâđêôơưáàảãạấầẩẫậắằẳẵặéèẻẽẹếềểễệíìỉĩịóòỏõọốồổỗộớờởỡợúùủũụứừửữựýỳỷỹỵ'))

VI_PHRASES=('đăng nhập','đăng ký','trang chủ','liên hệ','sản phẩm','dịch vụ','giới thiệu','mật khẩu','tài khoản','tìm kiếm','chính sách','điều khoản','hỗ trợ','mua ngay','đặt hàng','khuyến mãi','thanh toán','nạp tiền','rút tiền','bảo mật','số điện thoại','học sinh','giáo dục','khách hàng','tuyển dụng','trực tiếp','lịch thi đấu','vận chuyển')
# Conservative identification from visible prose. Metadata is intentionally
# excluded; scripts are strong signals and Latin scripts need a clear lead.
LANGUAGE_STOPWORDS={
 'en':('the','and','you','your','for','with','this','that','from','have','sign in','log in','account','contact','shop','welcome','our','are','is','to','of','in','on','we','will','can','more','about','not','all','by','as','if','be','what','how','or','an','here','free','home','service','products','customer','services','information'),
 'es':('el','la','los','las','de','del','para','con','por','una','que','bienvenido','inicio','servicios','contacto','cuenta','iniciar sesión','tienda','más','es','en','un','como','está','su','sus','producto','productos','cliente','clientes','español','hoy','noticias','gratis','dirección','teléfono','sobre','nosotros','desde','puede','comprar','correo'),
 'pt':('o','a','os','as','do','da','dos','das','para','com','uma','que','você','bem-vindo','entrar','serviços','contato','conta','senha','grátis','em','é','são','não','mais','seu','sua','por','tem','sobre','nossa','nosso','todos','empresa','loja','agora','comprar','cliente','clientes','produtos','página','início'),
 'fr':('le','la','les','des','du','de','pour','avec','une','vous','bienvenue','connexion','mot de passe','services','contact','compte','notre','votre','et','est','sur','pas','dans','plus','nous','chez','site','produits','livraison','boutique','acheter','français','comment','accueil','votre','notre','pourquoi','depuis'),
 'de':('der','die','das','den','und','mit','für','eine','ist','willkommen','anmelden','passwort','konto','kontakt','leistungen','sie','wir','ihre','von','auf','im','aus','als','sind','ein','zu','nicht','mit','service','produkte','startseite','über','mehr','diese','hier','haben','können','werden'),
 'it':('il','lo','gli','della','del','per','con','una','benvenuto','accedi','password','servizi','contatto','account','nostro','vostro','che','sono'),
 'nl':('de','het','een','van','voor','met','welkom','inloggen','wachtwoord','contact','diensten','uw','onze','zijn','niet','op'),
 'pl':('i','oraz','dla','jest','się','nie','zaloguj','hasło','konto','kontakt','usługi','witamy','przez','które','strona'),
 'ru':('и','в','не','на','для','это','что','как','войти','пароль','аккаунт','контакт','услуги','добро пожаловать','магазин'),
 'ja':('です','ます','ログイン','パスワード','アカウント','お問い合わせ','サービス','ようこそ','会社','情報'),
 'ko':('입니다','하세요','로그인','비밀번호','계정','문의','서비스','환영합니다','회사','정보'),
 'zh':('的','是','欢迎','登录','密码','账户','服务','联系我们','公司','我们'),
 'id':('yang','dan','untuk','dengan','dari','anda','selamat datang','masuk','kata sandi','layanan','hubungi','akun'),
 'tr':('ve','bir','için','ile','giriş','şifre','hesap','hizmetler','iletişim','hoş geldiniz','bu','çok','daha','olarak','için','iletişim','ürünler','hakkımızda','giriş yap','şimdi','tüm','yeni','sayfa','müşteri','sipariş','hizmet'),
}
LANGUAGE_NAMES={'en':'English','es':'Spanish','pt':'Portuguese','fr':'French','de':'German','it':'Italian','nl':'Dutch','pl':'Polish','ru':'Russian','ja':'Japanese','ko':'Korean','zh':'Chinese','ar':'Arabic','bn':'Bengali','hi':'Hindi','th':'Thai','el':'Greek','vi':'Vietnamese','id':'Indonesian','tr':'Turkish'}

def detect_primary_language(visible):
    text=' '.join((visible or '').split());letters=[c for c in text if c.isalpha()]
    if len(letters)<100:return {'language':'unknown','confidence':0.0,'ratio':0.0,'scores':{}}
    scripts={'ja':sum('\u3040'<=c<='\u30ff' for c in letters),'ko':sum('\uac00'<=c<='\ud7af' for c in letters),'zh':sum('\u4e00'<=c<='\u9fff' for c in letters),'ru':sum('\u0400'<=c<='\u04ff' for c in letters),'ar':sum('\u0600'<=c<='\u06ff' for c in letters),'bn':sum('\u0980'<=c<='\u09ff' for c in letters),'hi':sum('\u0900'<=c<='\u097f' for c in letters),'th':sum('\u0e00'<=c<='\u0e7f' for c in letters),'el':sum('\u0370'<=c<='\u03ff' for c in letters)}
    total=len(letters);script,amount=max(scripts.items(),key=lambda x:x[1]);latin_share=sum(('a'<=c.lower()<='z') for c in letters)/total
    if amount/total>=.18 and latin_share>=.25:
        return {'language':'multi','confidence':.75,'ratio':round(max(amount/total,latin_share),3),'scores':{script:round(amount/total,3),'latin':round(latin_share,3)}}
    if amount/total>=.30:
        share=amount/total
        return {'language':script,'confidence':round(min(.99,.65+share*.34),3),'ratio':round(share,3),'scores':{script:round(share,3)}}
    words=re.findall(r"[a-zà-ÿăâđêôơưáàảãạấầẩẫậắằẵặéèẻẽẹếềểệíìỉĩịóòỏõọốồổỗộớờởợúùủụứừữựýỳỷỹỵ]+",text.casefold())
    if len(words)<25:return {'language':'unknown','confidence':0.0,'ratio':0.0,'scores':{}}
    scores={lang:sum(2 if ' ' in term else 1 for term in terms if (term in text.casefold() if ' ' in term else term in words)) for lang,terms in LANGUAGE_STOPWORDS.items() if lang not in ('ru','ja','ko','zh','ar','bn','hi','th','el')}
    vi=sum(contains(text.casefold(),term) for term in VI_CONTENT_MARKERS)+2*sum(contains(text.casefold(),term) for term in VI_PHRASES)
    scores['vi']=vi
    ranked=sorted(scores.items(),key=lambda x:x[1],reverse=True);best,score=ranked[0];second=ranked[1][1]
    ratio=score/max(1,score+second);confidence=min(.99,.55+ratio*.25+min(score,10)*.02)
    if score>=5 and second>=3 and ratio<.70:return {'language':'multi','confidence':round(confidence,3),'ratio':round(ratio,3),'scores':scores}
    if score<5 or ratio<.58:return {'language':'unknown','confidence':round(confidence,3),'ratio':round(ratio,3),'scores':scores}
    return {'language':best,'confidence':round(confidence,3),'ratio':round(ratio,3),'scores':scores}
# Contextual organization categories generalize beyond a few hard-coded brands.
ORG_PHRASES=('ngân hàng','ví điện tử','sở giáo dục','bộ giáo dục','ủy ban nhân dân','trường đại học','bưu điện','vietnam bank','bank of vietnam','vietnam university','vietnam airlines','viettel','zalopay','momo','vnpt','mobifone','vinaphone')

def extract_features(dom,html='',url='',visual_evidence=None):
    # `url` remains in the signature for compatibility with existing callers,
    # but it is deliberately never read: URLs are identity/linkage only.
    visible=norm(dom.get('visible_text',''));title=norm(dom.get('title',''))
    language=detect_primary_language(visible)
    descriptions=' '.join(norm(m.get('content','')) for m in dom.get('meta',[]) if isinstance(m,dict) and str(m.get('name','')).lower()=='description')
    primary=title+' '+descriptions+' '+visible[:3000]
    parser=IdentityParser()
    # Login forms can appear well after large inline scripts and bootstrap data.
    # Keep parsing bounded, but large enough to include rendered service forms.
    try:parser.feed(html[:1500000])
    except (ValueError,TypeError):pass
    phrase_count=sum(p in visible for p in VI_PHRASES)
    vi_content_markers=sum(contains(visible,p) for p in VI_CONTENT_MARKERS)
    vi_accented_markers=sum(contains(visible,p) for p in VI_ACCENT_MARKERS)
    currency=len(re.findall(r'\d[\d,.\s]{0,18}(?:₫|vnđ|vnd)(?!\w)',visible))
    phone=bool(re.search(r'(?<!\w)\+84(?:[ .-]?\d){8,10}(?!\d)',visible))
    place=sum(contains(primary,p) for p in ('hà nội','hồ chí minh','đà nẵng','hanoi','ho chi minh','da nang','đắk lắk','cần thơ','hải phòng'))
    country=bool(re.search(r'\b(?:vietnam|viet nam|việt nam)\b',primary))
    vi_locale=bool(re.match(r'^vi(?:[-_]|$)',parser.lang) or re.match(r'^vi(?:[-_]|$)',parser.locale))
    org=sum(bool(re.search(r'(?<!\w)'+re.escape(p)+r'(?!\w)',primary)) for p in ORG_PHRASES)
    billing=sum(p in visible for p in ('pricing','price','starts at','subscription','membership','every 4 weeks','cancel anytime','checkout','billing'))
    serving=bool(re.search(r'(?:in|for|across|to) (?:vietnam|viet nam|vietnamese)\b|vietnam(?:ese)? (?:market|customers|users|delivery|office|services)',primary))
    headings=norm(' '.join(h for h in parser.headings if norm(h) in visible))
    identity=title+' '+descriptions+' '+headings
    editorial=parser.page_type=='article' or bool(re.search(r'\b(?:news article|press coverage|review of|comparison|alternatives to|reports on)\b',identity))
    actions=bool(re.search(r'\b(?:log\s?in|sign\s?in|open (?:an? )?account|apply now|book now|track|shop now|our services|our products|contact us|about us|we (?:offer|provide))\b',primary))
    sector_count=sum(any(contains(primary,t) for t in terms) for terms in SECTOR_TERMS.values())
    matching=[e for e in ENTITIES if any(contains(primary,a) for a in e['aliases'])]
    brand_identity=[];official=[]
    for entity in ENTITIES:
        sector=any(contains(primary,t) for t in SECTOR_TERMS[entity['sector']])
        local_anchor=country or phone or currency>0 or phrase_count>=2
        named=any(contains(identity,a) and (a not in entity.get('restricted_aliases',[]) or local_anchor) for a in entity['aliases'])
        # Ambiguous names such as MoMo/Tiki need an independent VN anchor.
        anchor=not entity.get('ambiguous') or local_anchor
        if named and sector and anchor and actions and not editorial:brand_identity.append(entity['id'])
        if named and sector and anchor and actions and not editorial:official.append(entity['id'])
    # Historical feature name retained for rule compatibility; it now means
    # that page text identifies a Vietnam-facing service, never a URL route.
    market_identity=bool(serving and sector_count and actions and not editorial)
    service_heading=bool(re.search(r'\b(?:vietnam|viet nam|vietnamese)\b',identity) and sector_count and actions and not editorial)
    contact=bool(re.search(r'\b(?:contact|address|head office|office|hotline)\b|liên hệ|địa chỉ',primary))
    global_service=bool(re.search(r'\b(?:worldwide|global (?:delivery|shipping|services|leader)|international (?:shipping|delivery|services)|countries we serve)\b',primary))
    unaccented=sum(contains(primary,p) for p in UNACCENTED)
    unaccented_auth=sum(contains(primary,p) for p in ('dang nhap','dang ky','mat khau','tai khoan'))
    sign_in_ui=bool(re.search(r'\b(?:sign in|log in|create account|đăng nhập|đăng ký|enter your password|email or phone|iniciar sesión|iniciar sesion|crear cuenta|entrar|connexion|se connecter|mot de passe|anmelden|passwort|ログイン|パスワード|로그인|비밀번호|登录|密码|войти|пароль)\b',primary+' '+' '.join(norm(x) for x in parser.button_text)))
    # Many first-step account pages ask for an email/username before showing a
    # password field. Require a real form and a named service identity.
    credential_form=parser.form_count>0 and parser.email_fields>0 and sign_in_ui
    vn_org_domains=sorted(set(re.findall(r'(?<![\w.-])(?:[a-z0-9-]+\.)+(?:edu|gov)\.vn(?![\w.-])',
        (html+' '+visible).casefold())))
    vn_organization_targeting=bool(credential_form and vn_org_domains)
    us_tax_identity=bool(
        (contains(primary,'internal revenue service') or contains(primary,'irs'))
        and any(contains(primary,term) for term in ('tax refund','tax return','tax transcript','irs statement',
            'tax records','form 1040','w-2','1099','federal tax'))
        and bool(re.search(r'\b(?:sign\s?in|log\s?in|download|view|retrieve|claim|file|submit|verify|update)\b',
            primary+' '+' '.join(norm(x) for x in parser.button_text)))
    )
    platform_official=[];platform_alternate=[];platform_mentions=[]
    for platform in PLATFORMS:
        brand_terms=platform['identity_terms']
        identity_match=any(contains(identity,t) for t in brand_terms)
        body_match=any(contains(primary,t) for t in brand_terms)
        app_ui=any(sum(contains(primary,t) for t in signature['terms'])>=signature['minimum']
                   for signature in platform.get('alternate_signatures',[]))
        restricted=set(platform.get('restricted_identity_terms',[]))
        restricted_only=bool(restricted) and not any(contains(identity+' '+primary,t) for t in brand_terms if t not in restricted)
        if restricted_only and not (credential_form or app_ui):
            identity_match=False;body_match=False
        if identity_match or body_match:platform_mentions.append(platform['id'])
        # A neutral brand match needs text in the captured page, not a hostname.
        # Credential UI / product-documentation signatures disambiguate alternates.
        if identity_match and len(visible)>=80 and ((credential_form and sign_in_ui) or app_ui):
            platform_alternate.append(platform['id'])
    # A page naming several platforms at once may be a portal or article. Leave
    # it for review instead of attributing a shared credential form to one brand.
    if len(platform_alternate)>1:platform_alternate=[]
    asia_context=bool(re.search(r'\bsoutheast asia\b|\bsea region\b|\basia-pacific\b|\bapac\b|\bmekong\b',primary))
    visual=visual_evidence if isinstance(visual_evidence,dict) else {}
    visual_reviewed=visual.get('reviewed') is True
    visual_vn_signals=[str(x) for x in visual.get('vietnam_signals',[]) if isinstance(x,str) and x.strip()] if visual_reviewed else []
    visual_foreign_signals=[str(x) for x in visual.get('foreign_market_signals',[]) if isinstance(x,str) and x.strip()] if visual_reviewed else []
    any_vn=(phrase_count>0 or currency>0 or phone or country or place>0 or bool(brand_identity)
            or market_identity or service_heading or asia_context or bool(visual_vn_signals))
    foreign=[]
    # A locale is only supporting metadata. It must be paired with a local
    # currency and local identifier in page content; hostnames are not read.
    profiles=(
      ('ES',parser.lang.startswith('es'),bool(re.search(r'€|\beur\b',visible)),bool(re.search(r'\+34|españa|espana|spain|\bnif\b|\bcif\b',visible))),
      ('DE',parser.lang.startswith('de'),bool(re.search(r'€|\beur\b',visible)),bool(re.search(r'\+49|straße|strasse|\bgmbh\b|deutschland',visible))),
      ('PL',parser.lang.startswith('pl'),bool(re.search(r'\bpln\b|\bzł\b',visible)),bool(re.search(r'\+48|\bpolska\b|\bpoland\b|\bnip\b',visible))),
      ('UK',parser.lang.startswith('en-gb'),bool(re.search(r'£|\bgbp\b',visible)),bool(re.search(r'\+44|united kingdom|\b[a-z]{1,2}\d[a-z\d]? \d[a-z]{2}\b',visible))),
      ('US',parser.lang.startswith('en'),bool(re.search(r'\busd\b|us\$',visible)),bool(re.search(r'\b(?:ca|ny|tx|fl|wa|il|va|oh|pa) \d{5}(?:-\d{4})?\b',visible)) and bool(re.search(r'\+1[ .(-]?\d',visible))),
      ('RU',parser.lang.startswith('ru'),bool(re.search(r'₽|\bруб\b|\brub\b',visible)),bool(re.search(r'\+7|россия|москва',visible))),
      ('CZ',parser.lang.startswith('cs'),bool(re.search(r'\bkč\b|\bczk\b',visible)),bool(re.search(r'\+420|česká|praha|\bičo\b',visible))),
    )
    for code,locale,money,local_contact in profiles:
        if locale and money and local_contact:foreign.append(code)
    explicit_market_countries={
        'IN':bool((re.search(r'\b(?:india|bharat)\b',primary) and
                   re.search(r'₹|\binr\b|\bministry of home affairs\b|\bgovernment of india\b',primary)) or
                  (re.search(r'₹',primary) and billing>=1)),
        'US':bool(re.search(r'\b(?:united states|u\.?s\.?a?\.?|american)\b',primary) and
                  re.search(r'\+1[ .(-]?\d|\bstate of [a-z ]+\b|\birs\b|\binternal revenue service\b',primary)),
        'AU':bool(re.search(r'\b(?:australia|australian)\b',primary) and
                  re.search(r'\+61|\baud\b|\bgovernment of australia\b',primary)),
        'BR':bool(re.search(r'\b(?:brazil|brasil)\b',primary) and
                  re.search(r'\br\$|\bbrl\b|\+55|\bcnpj\b|\bcpf\b',primary)),
        'CA':bool(re.search(r'\bcanada\b',primary) and re.search(r'\bcad\b|\+1|\bprovince of\b',primary)),
        'FR':bool(re.search(r'\bfrance\b',primary) and re.search(r'\+33|\beur\b|\b€',primary)),
        'DE':bool(re.search(r'\b(?:germany|deutschland)\b',primary) and re.search(r'\+49|\beur\b|\b€',primary)),
        'ES':bool(re.search(r'\b(?:spain|españa|espana)\b',primary) and re.search(r'\+34|\beur\b|\b€',primary)),
        'IT':bool(re.search(r'\b(?:italy|italia)\b',primary) and re.search(r'\+39|\beur\b|\b€',primary)),
        'JP':bool(re.search(r'\b(?:japan|日本)\b',primary) and re.search(r'¥|\bjpy\b|\+81',primary)),
        'CN':bool(re.search(r'\b(?:china|中国)\b',primary) and re.search(r'¥|\bcny\b|\+86',primary)),
    }
    foreign += sorted(code for code,identified in explicit_market_countries.items() if identified and code not in foreign)
    foreign_language=language['language'] not in ('unknown','vi','en','multi') and language['confidence']>=.18 and language['ratio']>=.58
    return {
        'vi_ui_phrases':phrase_count,'vi_primary_phrases':sum(p in primary for p in VI_PHRASES),
        'vi_content_markers':vi_content_markers,'vi_accented_markers':vi_accented_markers,
        'visible_chars':len(visible),'vi_locale':vi_locale,'vn_phone':phone,
        'vn_places':place,'vn_country_primary':country,'vnd_prices':currency,'organization_context':org,
        'billing_context':billing,'vn_service_context':serving,'any_vn_context':any_vn,
        'foreign_local_markets':len(foreign),'foreign_market_codes':foreign,
        'vn_brand_identity':len(brand_identity),'vn_brand_ids':brand_identity,
        'vn_entity_mentions':[e['id'] for e in matching if (not e.get('ambiguous') or e['id'] in brand_identity)
            and (not set(e.get('restricted_aliases',[])) & set(e.get('aliases',[])) or e['id'] in brand_identity)],
        'official_vn_service':len(official),'official_entity_ids':official,
        'vn_market_route':market_identity,'vn_service_heading':service_heading,
        'contact_context':contact,'global_service_context':global_service,
        'unaccented_vi_phrases':unaccented,'unaccented_auth_phrases':unaccented_auth,
        'service_sectors':sector_count,'editorial_context':editorial,
        'platform_mentions':platform_mentions,'platform_mention_count':len(platform_mentions),'platform_official_ids':platform_official,
        'platform_official_count':len(platform_official),'platform_alternate_ids':platform_alternate,
        'platform_alternate_count':len(platform_alternate),'credential_form':credential_form,
        'sign_in_ui':sign_in_ui,'vn_organization_targeting':vn_organization_targeting,
        'vn_organization_domains':vn_org_domains,'us_tax_identity':us_tax_identity,
        'visual_vn_evidence':bool(visual_reviewed and visual_vn_signals),
        'visual_foreign_evidence':bool(visual_reviewed and visual_foreign_signals),
        'visual_vn_signals':visual_vn_signals,'visual_foreign_signals':visual_foreign_signals,
        'foreign_market_targeting':len(foreign)+(len(visual_foreign_signals) if visual_reviewed else 0),
        'primary_language':language['language'],
        'language_confidence':language['confidence'],'language_dominance':language['ratio'],
        'foreign_primary_language':foreign_language,
        'form_fields':{'email':parser.email_fields,'password':parser.password_fields},
    }

def classify(dom,html='',url='',evidence=None,enabled_rules=None,visual_evidence=None):
    if (not isinstance(dom,dict) or dom.get('truncated') is not False or not isinstance(dom.get('visible_text'),str)
        or not isinstance(dom.get('meta',[]),list) or not evidence or evidence.get('html_available') is not True
        or evidence.get('text_matches_dom') is not True):
        return {'label':'UNKNOWN','reason':'EVIDENCE_INCOMPLETE','rules':[],'evidence':[]}
    features=extract_features(dom,html,url,visual_evidence);active=set(enabled_rule_ids() if enabled_rules is None else enabled_rules)
    hits=[r for r in RULES if r['id'] in active and all(_matches(features,t) for t in r['terms'])]
    # Conflicting positive and foreign-market signals abstain. Brand recognition
    # remains neutral and never decides geography by itself.
    decisive=[r for r in hits if r['label']!='UNKNOWN']
    votes={r['label'] for r in decisive};ids=sorted(r['id'] for r in hits)
    evidence=[]
    for rid in ids:
        if rid in ('VRF-013','VRF-014'):
            key='platform_mentions' if rid=='VRF-013' else 'platform_alternate_ids'
            evidence.extend(next(p['evidence'] for p in PLATFORMS if p['id']==pid)+' Brand identity alone does not establish Vietnam targeting.' for pid in features[key])
        elif rid=='VRF-001':evidence.append(f"{features['vi_ui_phrases']} cụm giao diện tiếng Việt; {features['visible_chars']} ký tự nội dung")
        elif rid=='VRF-012':evidence.append(f"{features['unaccented_vi_phrases']} cụm tiếng Việt không dấu trong giao diện dịch vụ")
        elif rid=='VRF-015':evidence.append(f"Visible text có {features['vi_content_markers']} từ ngữ cảnh tiếng Việt khác nhau, trong đó {features['vi_accented_markers']} từ có dấu")
        elif rid=='VRF-016':evidence.append(f"Nội dung hiển thị chủ yếu bằng {LANGUAGE_NAMES.get(features['primary_language'],features['primary_language'])}; ngôn ngữ khác tiếng Việt/Anh, không có dấu hiệu liên quan Việt Nam")
        elif rid=='VRF-006':evidence.append('Locale, tiền tệ và định danh liên hệ trong nội dung cùng chỉ về một thị trường nước ngoài; không thấy tín hiệu Việt Nam')
        elif rid=='VRF-019':evidence.extend(features['visual_foreign_signals'] or features['foreign_market_codes'])
        elif rid=='VRF-020':evidence.extend(features['visual_vn_signals'])
        else:evidence.append(rid+' khớp điều kiện: '+next(r['condition'] for r in RULES if r['id']==rid))
    visual_conflict=bool(visual_evidence.get('reviewed') is True and visual_evidence.get('dom_screenshot_conflict')) if isinstance(visual_evidence,dict) else False
    if visual_conflict:label='UNKNOWN';reason='RULE_CONFLICT'
    elif len(votes)==1:label=next(iter(votes));reason='+'.join(ids)
    elif votes:label='UNKNOWN';reason='RULE_CONFLICT'
    else:
        label='UNKNOWN'
        reason='INTERNATIONAL_BRAND_WITHOUT_VN_TARGETING' if any(r['id'] in ('VRF-013','VRF-014') for r in hits) else 'NO_CONFIDENT_RULE'
    return {'label':label,'reason':reason,'rules':ids,'evidence':evidence}


VN_BRAND_NAMES={
    'vietcombank':'Vietcombank','bidv':'BIDV','techcombank':'Techcombank','momo':'MoMo',
    'zalopay':'ZaloPay','viettel':'Viettel','vnpt':'VNPT','tiki':'Tiki','fpt':'FPT',
    'vinamilk':'Vinamilk','vietnam-airlines':'Vietnam Airlines','vietnam-post':'Vietnam Post',
    'rmit-vietnam':'RMIT Vietnam','government':'Vietnam Government Portal',
}

def _brand_records(features):
    platforms={item['id']:item for item in PLATFORMS}
    entities={item['id']:item for item in ENTITIES}
    records=[]
    for brand_id in sorted(set(features.get('vn_entity_mentions',[]))):
        entity=entities.get(brand_id)
        if entity:
            records.append({'name':VN_BRAND_NAMES.get(brand_id,brand_id),'category':'VIETNAMESE',
                'identity_level':'SERVICE_IDENTITY' if brand_id in features.get('vn_brand_ids',[]) else 'MENTION',
                'matched_terms':[term for term in entity.get('aliases',[]) if contains(norm(' '.join(features.get('_identity_text',[]))),term)]})
    platform_ids=set(features.get('platform_mentions',[]))
    for brand_id in sorted(platform_ids):
        platform=platforms.get(brand_id)
        if platform:
            level='PAGE_UI' if brand_id in features.get('platform_alternate_ids',[]) else 'MENTION'
            page_text=' '.join(features.get('_identity_text',[]))
            matched=[term for term in platform.get('identity_terms',[]) if contains(page_text,term)]
            records.append({'name':platform['name'],'category':'INTERNATIONAL','identity_level':level,
                'matched_terms':matched})
    return records

def _confidence(label,rules):
    rules=set(rules)
    if label=='VN_RELEVANT':
        strong={'VRF-001','VRF-003','VRF-004','VRF-005','VRF-007','VRF-008','VRF-009','VRF-010','VRF-011','VRF-012','VRF-015','VRF-017','VRF-020'}
        return 'HIGH' if rules & strong else 'MEDIUM'
    if label=='NOT_VN_RELEVANT':return 'HIGH' if rules & {'VRF-006','VRF-018','VRF-021'} else 'MEDIUM'
    return 'LOW'

def analyze_relevance(dom,html='',url='',evidence=None,enabled_rules=None,*,source=None,analysis_timestamp=None,visual_evidence=None):
    """Assess targeting from page content and explicitly reviewed screenshot evidence."""
    decision=classify(dom,html,url,evidence,enabled_rules,visual_evidence)
    label={'VN_RELEVANT':'VN_RELATED','NOT_VN_RELEVANT':'NON_VN','UNKNOWN':'UNKNOWN'}[decision['label']]
    visible=norm(dom.get('visible_text','')) if isinstance(dom,dict) else ''
    features=extract_features(dom,html,url,visual_evidence) if isinstance(dom,dict) else {}
    if features:
        features['_identity_text']=[norm(dom.get('title','')),visible[:3000]]
    brands=_brand_records(features)
    evidence_items=[]
    def add(kind,value,strength,source_name='DOM'):
        if value and not any(x['type']==kind and x['value']==value for x in evidence_items):
            evidence_items.append({'type':kind,'value':value,'strength':strength,'source':source_name})
    if features:
        matched_vi=[term for term in VI_PHRASES if term in visible]
        if matched_vi:add('LANGUAGE','Vietnamese interface phrases found: '+', '.join(matched_vi[:8]),'HIGH' if len(matched_vi)>=3 else 'MEDIUM')
        if features['vi_content_markers']>=6 and features['vi_accented_markers']>=4:
            add('LANGUAGE',f"Vietnamese visible-text markers: {features['vi_content_markers']} (accented: {features['vi_accented_markers']})",'HIGH')
        if features['vn_country_primary']:
            match=re.search(r'\b(?:vietnam|viet nam|việt nam)\b',visible,re.I)
            add('GEOGRAPHIC',match.group(0) if match else 'Vietnam location named in page identity','HIGH')
        if features['vn_phone']:
            add('GEOGRAPHIC','Vietnam calling code +84 is visible','HIGH')
        if features['vnd_prices']:
            matches=re.findall(r'\d[\d,.\s]{0,18}(?:₫|vnđ|vnd)(?!\w)',visible,re.I)
            add('PAYMENT','VND currency shown: '+', '.join(x.strip() for x in matches[:4]),'HIGH' if len(matches)>=2 else 'MEDIUM')
        if features['vn_places']:
            places=[p for p in ('hà nội','hồ chí minh','đà nẵng','hanoi','ho chi minh','da nang','đắk lắk','cần thơ','hải phòng') if contains(visible,p)]
            add('GEOGRAPHIC','Vietnam place names: '+', '.join(places),'HIGH')
        if features['vn_brand_ids']:
            names=[VN_BRAND_NAMES.get(brand_id,brand_id) for brand_id in features['vn_brand_ids']]
            add('ORGANIZATION','Vietnamese service identity: '+', '.join(names),'HIGH')
        if features['vn_organization_targeting']:
            add('ORGANIZATION','Login form requests a Vietnamese institutional email domain: '+', '.join(features['vn_organization_domains']),'HIGH','HTML/DOM')
        if features['us_tax_identity']:
            add('FOREIGN_MARKET','U.S. Internal Revenue Service identity plus a tax statement/retrieval action','HIGH')
        if features['vn_market_route']:
            add('TARGETING','Page text identifies a Vietnam-facing service and service action','HIGH')
        market_names={'IN':'India','US':'United States','AU':'Australia','BR':'Brazil','CA':'Canada','FR':'France','DE':'Germany','ES':'Spain','IT':'Italy','JP':'Japan','CN':'China','PL':'Poland','UK':'United Kingdom','RU':'Russia','CZ':'Czechia'}
        for code in features['foreign_market_codes']:
            add('FOREIGN_MARKET',f"Page-content indicators identify {market_names.get(code,code)} as a local target market",'HIGH')
        if features['primary_language'] not in ('unknown','vi','en','multi'):
            add('LANGUAGE',f"Primary visible language detected: {LANGUAGE_NAMES.get(features['primary_language'],features['primary_language'])} ({features['visible_chars']} visible characters)",'MEDIUM')
        for value in features['visual_vn_signals']:
            evidence_items.append({'type':'GEOGRAPHIC','value':value,'strength':'HIGH','source':'SCREENSHOT_HUMAN_REVIEW'})
        for value in features['visual_foreign_signals']:
            evidence_items.append({'type':'FOREIGN_MARKET','value':value,'strength':'HIGH','source':'SCREENSHOT_HUMAN_REVIEW'})
        if features.get('credential_form') or features.get('sign_in_ui'):
            evidence_items.append({'type':'FORM','value':f"Captured page has {features['form_fields']['email']} email/identifier and {features['form_fields']['password']} password input(s); sign-in language is present.",'strength':'MEDIUM','source':'HTML/DOM'})
    visual=visual_evidence if isinstance(visual_evidence,dict) else {}
    if visual.get('reviewed') is True:
        for name in visual.get('brand_mentions',[]):
            if isinstance(name,str) and name.strip() and not any(b['name'].casefold()==name.casefold() for b in brands):
                brands.append({'name':name.strip(),'category':'INTERNATIONAL','identity_level':'SCREENSHOT_IDENTITY','matched_terms':[name.strip()]})
                evidence_items.append({'type':'BRAND','value':name.strip()+' (brand text/logo visible in screenshot)','strength':'MEDIUM','source':'SCREENSHOT_HUMAN_REVIEW'})
    for brand in brands:
        strength='HIGH' if brand['identity_level'] in ('SERVICE_IDENTITY','PAGE_UI') else 'MEDIUM'
        add('BRAND',f"{brand['name']} ({brand['category']}; {brand['identity_level'].lower().replace('_',' ')})",strength,
            'SCREENSHOT_HUMAN_REVIEW' if brand['identity_level']=='SCREENSHOT_IDENTITY' else 'DOM')
    if decision['reason']=='EVIDENCE_INCOMPLETE':
        reason='Saved page evidence is incomplete or inconsistent; VN relevance cannot be determined.'
    elif decision['reason']=='RULE_CONFLICT':
        reason='Saved page evidence contains both Vietnam-targeting and foreign-market signals; review is needed.'
    elif label=='VN_RELATED':
        reason='Saved page evidence contains Vietnam-related language, organization, payment, geographic, or target-market signals.'
    elif label=='NON_VN':
        reason='Saved page evidence identifies a specific non-Vietnam target market and contains no decisive Vietnam-targeting signal.'
    elif decision['reason']=='INTERNATIONAL_BRAND_WITHOUT_VN_TARGETING':
        reason='A service brand is identified, but the saved page does not establish the target country or Vietnam relevance.'
    else:
        reason='Available page evidence does not establish Vietnam targeting or a sufficiently specific alternative target market.'
    brand_names=list(dict.fromkeys(item['name'] for item in brands))
    categories=list(dict.fromkeys(item['category'] for item in brands))
    brand=brand_names[0] if len(brand_names)==1 else None
    category=categories[0] if len(categories)==1 else 'MULTIPLE' if categories else 'UNKNOWN'
    return {'label':label,'confidence':_confidence(decision['label'],decision['rules']),'evidence':evidence_items,
        'reason':reason,'brand':brand,'brand_category':category,'brands':brands,
        'source':source,'analysis_timestamp':analysis_timestamp,'rule_ids':decision['rules'],
        'engine_revision':ENGINE_REVISION,'internal_label':decision['label'],'internal_reason':decision['reason']}

def enabled_rule_ids(path=SETTINGS_PATH):
    return frozenset(r['id'] for r in rules_payload(path) if r['enabled'])

def _validated_rule_states(path=SETTINGS_PATH):
    defaults={r['id']:r.get('enabled_by_default',True) is True for r in RULES}
    target=Path(path)
    if not target.exists():return defaults
    try:data=json.loads(target.read_text(encoding='utf-8'))
    except (OSError,UnicodeError,json.JSONDecodeError) as exc:
        raise ValueError(f'VRF settings file is unreadable or invalid: {target}: {exc}') from exc
    if not isinstance(data,dict) or set(data)-{'enabled'} or not isinstance(data.get('enabled'),dict):
        raise ValueError(f'VRF settings file must contain an enabled object: {target}')
    states=data['enabled']
    if any(type(value) is not bool for value in states.values()):
        raise ValueError(f'VRF settings file contains non-boolean rule values: {target}')
    return {rule_id:states.get(rule_id,default) for rule_id,default in defaults.items()}

def rules_payload(path=SETTINGS_PATH):
    states=_validated_rule_states(path)
    return [{**r,'enabled':states[r['id']]} for r in RULES]
def set_rule_enabled(rule_id,enabled,path=SETTINGS_PATH):
    from backend.repositories.cqf import _SETTINGS_LOCK
    import os,tempfile
    if rule_id not in {r['id'] for r in RULES} or not isinstance(enabled,bool):raise ValueError('Cấu hình VRF không hợp lệ')
    with _SETTINGS_LOCK:
        states={r['id']:r['enabled'] for r in rules_payload(path)};states[rule_id]=enabled;target=Path(path);target.parent.mkdir(parents=True,exist_ok=True)
        fd,tmp=tempfile.mkstemp(dir=target.parent,prefix='.vrf-settings-')
        try:
            with os.fdopen(fd,'w') as stream:json.dump({'enabled':states},stream,ensure_ascii=False,indent=2);stream.flush();os.fsync(stream.fileno())
            os.replace(tmp,target)
        finally:
            if Path(tmp).exists():Path(tmp).unlink()
    return rules_payload(path)
