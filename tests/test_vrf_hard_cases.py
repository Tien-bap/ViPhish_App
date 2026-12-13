"""Adversarial and representative VRF cases; no network or collection activity."""
import unittest
from backend.repositories import vrf


def classify(text, *, url='https://portal.example/', title='Portal', html='<html lang="en"></html>', truncated=False):
    dom={'title':title,'visible_text':text,'meta':[],'truncated':truncated}
    ev={'html_available':True,'text_matches_dom':True}
    return vrf.classify(dom,html,url,ev,enabled_rules={r['id'] for r in vrf.RULES})


class VRFHardCaseTests(unittest.TestCase):
    def test_20_hard_cases(self):
        cases=[]
        # 1 accented Vietnamese functional interface
        cases.append(('accented VI','VN_RELEVANT',classify('Trang chủ Đăng nhập Liên hệ Sản phẩm Dịch vụ. '+'Thông tin khách hàng và hỗ trợ. '*12,title='Trang chủ')))
        # 2 unaccented functional interface, deliberately lang=en
        cases.append(('unaccented VI','VN_RELEVANT',classify('Dang nhap Dang ky Mat khau Tai khoan Thanh toan Lien he San pham. '+'Dich vu khach hang. '*10,title='Dang nhap tai khoan',html='<html lang="en">')))
        # 3 Vietnamese provider in English
        cases.append(('VN brand English','VN_RELEVANT',classify('Personal banking. Sign in to manage your bank account and review your account activity. Contact us for customer support. '*2,title='Vietcombank - Online banking')))
        # 4 official Facebook
        cases.append(('Facebook official without VN targeting','UNKNOWN',classify('Facebook helps you connect and share with the people in your life. Log in or create an account. '+'More information. '*5,url='https://www.facebook.com/',title='Facebook - log in or sign up')))
        # 5 Facebook credential UI on another host
        cases.append(('Facebook alternate login without VN targeting','UNKNOWN',classify('Facebook Log in. Email or phone. Password. Forgot account? Create new account. '+'Continue to Facebook. '*5,title='Log in to Facebook',html='<html><form><input name="email"><input type="password" name="pass"></form></html>')))
        # 6 Instagram
        cases.append(('Instagram official without VN targeting','UNKNOWN',classify('Instagram. Share photos and videos with friends. Log in to Instagram. '+'Create account. '*8,url='https://www.instagram.com/',title='Instagram')))
        # 7 Google/Gmail
        cases.append(('Google official without VN targeting','UNKNOWN',classify('Sign in. Use your Google Account. Email or phone. Forgot email? Create account. '+'Google Account. '*5,url='https://accounts.google.com/',title='Sign in - Google Accounts')))
        # 8 Microsoft
        cases.append(('Microsoft official without VN targeting','UNKNOWN',classify('Microsoft account. Sign in to your account. Enter email, phone, or Skype. '+'Microsoft services. '*8,url='https://login.microsoftonline.com/',title='Sign in to your account')))
        # 9 TikTok
        cases.append(('TikTok official without VN targeting','UNKNOWN',classify('TikTok. Watch, discover and create short videos. Log in or sign up. '+'TikTok videos. '*8,url='https://www.tiktok.com/',title='TikTok - Make Your Day')))
        # 10 X
        cases.append(('X official without VN targeting','UNKNOWN',classify('X. Join the conversation. Log in to X or sign up. '+'Explore posts and trends. '*8,url='https://x.com/',title='X')))
        # 11 GitHub
        cases.append(('GitHub official without VN targeting','UNKNOWN',classify('GitHub is where people build software. Sign in to GitHub. '+'Developer platform. '*8,url='https://github.com/',title='GitHub')))
        # 12 analytics only
        cases.append(('Google Analytics only','UNKNOWN',classify('Welcome to our independent bakery. Our opening hours and menu are listed here. '+'Fresh bread daily. '*8,title='Sunny Bakery',html='<html><script src="https://www.google-analytics.com/analytics.js"></script></html>')))
        # 13 Facebook share button only
        cases.append(('Facebook share only','UNKNOWN',classify('A report about gardening tips and seasonal plants. Read our latest article. '+'Plants and gardens. '*8,title='Gardening Journal',html='<html><button>Share on Facebook</button></html>')))
        # 14 Microsoft SSO button on private portal, no provider credential form
        cases.append(('Microsoft SSO portal','UNKNOWN',classify('Northwind employee portal. Sign in with Microsoft to continue. Internal dashboard and payroll. '+'Employee resources. '*8,title='Northwind Portal',html='<html><button>Sign in with Microsoft</button></html>')))
        # 15 unknown global service
        cases.append(('Unknown international service','UNKNOWN',classify('Welcome to Acme Cloud. Sign in to your workspace and manage projects. '+'International service. '*8,title='Acme Cloud')))
        # 16 explicitly Vietnam-facing service in English
        cases.append(('English service for Vietnam','VN_RELEVANT',classify('We provide logistics and shipping services for Vietnam customers. Contact us to track your parcel. '+'Delivery services. '*8,title='Shipping services in Vietnam')))
        # 17 impersonation-like VN brand signal still identifies relevance only
        cases.append(('VN brand on other domain','VN_RELEVANT',classify('Personal banking. Sign in to manage your bank account and review your account activity. Contact us for customer support. '*2,title='Vietcombank Online Banking')))
        # 18 missing HTML fails closed
        cases.append(('Missing HTML','UNKNOWN',vrf.classify({'title':'Facebook','visible_text':'Facebook log in '*20,'meta':[],'truncated':False},'', 'https://www.facebook.com/', {'html_available':False,'text_matches_dom':True})))
        # 19 multi-brand off-host identity remains ambiguous
        cases.append(('Multiple platform brands','UNKNOWN',classify('Sign in to Google or Facebook. Email or phone. Password. '+'Continue. '*8,title='Google Facebook account portal',html='<html><form><input name="email"><input type="password"></form></html>')))
        # 20 foreign-market evidence contradicts no Vietnam/platform evidence only when coherent
        foreign='Local products cost 12 EUR. Muster GmbH. Telefon +49 30 123456. '+'Produkte und Kontakt. '*12
        cases.append(('Foreign local market','NOT_VN_RELEVANT',classify(foreign,url='https://sample.de/',title='Muster Produkte',html='<html lang="de"></html>')))

        failures=[]
        for name,expected,actual in cases:
            if actual['label']!=expected:failures.append(f'{name}: expected {expected}, got {actual}')
            if actual['label']!='UNKNOWN' and (not actual['rules'] or not actual.get('evidence')):failures.append(f'{name}: missing explanation {actual}')
        self.assertEqual(len(cases),20)
        self.assertEqual(failures,[])

    def test_suspicious_host_substrings_do_not_count_as_official(self):
        d=classify('Google Search. Sign in. '+'Search the web. '*8,url='https://google.com.evil.example/',title='Google Search')
        self.assertEqual(d['label'],'UNKNOWN')

    def test_google_docs_interface_on_other_host_is_identified(self):
        text='Day in the Life. Chia sẻ Đăng nhập Tệp Chỉnh sửa Xem Chèn Định dạng Công cụ Tiện ích Trợ giúp. '+'Tài liệu. '*12
        d=classify(text,url='https://shorturl.example/doc',title='Day in the Life - Google Tài liệu')
        self.assertEqual(d['label'],'UNKNOWN')
        self.assertIn('VRF-014',d['rules'])

    def test_mexc_trading_ui_and_short_vietnamese_login(self):
        mexc='Home Markets Trade Login Register Earn More Global Markets Crypto, stocks, oil and gold. '+'BTC ETH spot futures. '*8
        d=classify(mexc,title='MEXC Global')
        self.assertEqual(d['label'],'UNKNOWN')
        self.assertIn('VRF-014',d['rules'])
        vi='Sổ Câu Cá Zo cau cá ne mấy con vợ Đăng nhập Tên Mật khẩu Vào Chưa có tài khoản thì nhờ anh DB tạo giúp.'
        d=classify(vi,url='https://fishing.example/',title='Sổ Câu Cá',html='<html lang="vi"></html>')
        self.assertEqual(d['label'],'VN_RELEVANT')
        self.assertIn('VRF-001',d['rules'])
        self.assertEqual(classify('Đăng nhập Trang chủ Liên hệ')['label'],'UNKNOWN')

    def test_vietnamese_body_language_without_fixed_ui_phrases(self):
        text=('Trong thí nghiệm này, học sinh sử dụng dụng cụ để tách tinh dầu từ vỏ cam. '
              'Quy trình được thực hiện theo từng bước, sau đó hỗn hợp được làm nguội và thu lấy sản phẩm. '
              'Hãy quan sát hiện tượng và ghi lại kết quả vào sổ tay.')
        d=classify(text,title='Mô phỏng hóa học')
        self.assertEqual(d['label'],'VN_RELEVANT')
        self.assertIn('VRF-015',d['rules'])

    def test_foreign_language_exclusion_and_required_exceptions(self):
        spanish=('Bienvenido a nuestra tienda. Ofrecemos servicios para clientes de España. '
                 'Inicie sesión con su cuenta para comprar productos y contactar a nuestro equipo. ')*4
        d=classify(spanish,title='Tienda de productos',html='<html lang="es">')
        self.assertEqual(d['label'],'UNKNOWN');self.assertIn('VRF-016',d['rules'])
        # Language metadata and URL extension alone cannot make English relevant.
        self.assertEqual(classify('Welcome to our service. '+'This service is available to customers. '*12,
                                  url='https://example.vn/',html='<html lang="vi">')['label'],'UNKNOWN')
        # HTML language metadata is ignored when the visible content says Spanish.
        self.assertEqual(classify(spanish,title='Tienda',html='<html lang="en">')['label'],'UNKNOWN')
        japanese=('ようこそ。当社のサービスをご利用ください。アカウントにログインして、製品を購入し、お問い合わせください。会社情報とサービスの詳細をご覧ください。'*5)
        self.assertEqual(classify(japanese,title='サービス',html='<html lang="ja">')['label'],'UNKNOWN')
        korean=('환영합니다. 저희 서비스와 제품을 확인하세요. 계정에 로그인하고 문의해 주세요. 회사 정보와 고객 지원 서비스를 제공합니다.'*5)
        self.assertEqual(classify(korean,title='서비스',html='<html lang="ko">')['label'],'UNKNOWN')
        portuguese=('Bem-vindo à nossa loja. Oferecemos serviços para clientes em todo o Brasil. '
                    'Entre na sua conta para comprar produtos e falar com nossa equipe. ')*4
        self.assertEqual(vrf.detect_primary_language(portuguese)['language'],'pt')
        french=('Bienvenue sur notre site. Nous proposons des services aux clients en France. '
                'Connectez-vous à votre compte pour acheter des produits et contacter notre équipe. ')*4
        self.assertEqual(vrf.detect_primary_language(french)['language'],'fr')
        russian=('Добро пожаловать на наш сайт. Мы предлагаем услуги для клиентов в России. '
                 'Войдите в свою учетную запись и свяжитесь с нашей командой. ')*4
        self.assertEqual(vrf.detect_primary_language(russian)['language'],'ru')
        # International brand identity alone does not prove Vietnam targeting.
        fb=('Facebook Iniciar sesión. Correo electrónico o teléfono. Contraseña. '
            'Crea una cuenta nueva. Inicia sesión para continuar con Facebook. ')*4
        self.assertEqual(classify(fb,title='Facebook — Iniciar sesión',
                                  html='<html><form><input name="email"><input type="password" name="pass"></form></html>')['label'],'UNKNOWN')
        german=('Willkommen. Wir bieten Dienstleistungen für Kunden in Deutschland. '
                'Kontaktieren Sie unser Team für weitere Informationen. '*5)
        # A stated Southeast Asia focus is potentially contradictory evidence.
        self.assertEqual(classify(german+' We are specialists in Southeast Asia.',url='https://sample.de/',
                                  title='Holzhandel',html='<html lang="de">')['label'],'UNKNOWN')
        # Short copy and analytics/locale declarations are not language evidence.
        self.assertEqual(classify('Bonjour',title='Google Analytics',html='<html lang="fr"><script src="https://www.google-analytics.com/analytics.js"></script></html>')['label'],'UNKNOWN')
        self.assertEqual(classify(('Welcome to our website. Bienvenue sur notre site. '*6),
                                  title='Welcome / Bienvenue')['label'],'UNKNOWN')
        mixed=('Welcome to our service and customer information. '*8)+'ようこそ。当社のサービスをご利用ください。 '*8
        self.assertEqual(vrf.detect_primary_language(mixed)['language'],'multi')
        self.assertEqual(classify(mixed,title='Welcome / ようこそ')['label'],'UNKNOWN')


if __name__=='__main__':unittest.main()
