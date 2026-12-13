"""VRF behavior and minimal source-enum migration; no invented accuracy metrics."""
import tempfile
import unittest
from pathlib import Path
from backend.repositories import vrf
def decision(text,url='https://example.test/',html='<html lang="en">',**changes):
 dom={'title':'Page','visible_text':text,'meta':[],'truncated':False};dom.update(changes)
 return vrf.classify(dom,html,url,{'html_available':True,'text_matches_dom':True},enabled_rules={r['id'] for r in vrf.RULES})
class VRFTests(unittest.TestCase):
 def test_vietnamese_interface_requires_multiple_functional_phrases(self):
  self.assertEqual(decision('Trang chủ. Đăng nhập. Liên hệ. Sản phẩm. '+('Nội dung dành cho khách hàng. '*8))['label'],'VN_RELEVANT')
  self.assertEqual(decision('Sign in. English German Français Tiếng Việt 日本語')['label'],'UNKNOWN')
 def test_english_vietnam_pricing_and_foreign_identity(self):
  self.assertEqual(decision('PRICING SUBSCRIPTION TERMS 25,000 ₫ for 3 days, then 1,039,000 ₫ every 4 weeks. Cancel anytime. '+'Terms and conditions. '*5)['label'],'VN_RELEVANT')
  self.assertEqual(decision('Our local products cost 12 EUR. Muster GmbH. Telefon +49 30 123456. '+'Produkte und Kontakt. '*20,url='https://sample.de/',html='<html lang="de">')['label'],'NOT_VN_RELEVANT')
 def test_brand_collision_vn_domain_and_english_alone_abstain(self):
  for text,url in [('MicroPay MoMo Juba South Sudan. Payment available.','https://sample.com/'),('Security check. Confirm you are human.','https://sample.vn/'),('An English site offering online products and services.','https://sample.com/')]:self.assertEqual(decision(text,url)['label'],'UNKNOWN')
 def test_missing_or_truncated_evidence_abstains(self):
  self.assertEqual(decision('Trang chủ Đăng nhập Liên hệ '*20,truncated=True)['label'],'UNKNOWN')
  self.assertEqual(vrf.classify(None)['label'],'UNKNOWN')
 def test_rules_have_no_fabricated_evaluation_and_toggle_is_durable(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t)/'settings.json';self.assertEqual(len(vrf.enabled_rule_ids(p)),sum(rule.get('enabled_by_default',True) for rule in vrf.RULES))
   for rule in vrf.rules_payload(p):self.assertEqual(rule['evaluation'],{})
   vrf.set_rule_enabled('VRF-001',False,p);self.assertNotIn('VRF-001',vrf.enabled_rule_ids(p))
   vrf.set_rule_enabled('VRF-001',True,p);self.assertIn('VRF-001',vrf.enabled_rule_ids(p))
 def test_english_brand_impersonation_requires_identity_and_service(self):
  text='Personal banking. Sign in to manage your bank account and review your account activity. Contact us for customer support. '
  self.assertEqual(decision(text,title='Vietcombank - Online banking',url='https://untrusted.example/')['label'],'VN_RELEVANT')
  self.assertEqual(decision('News article. Reports on Vietcombank and its banking products. Contact us. '*3,title='News article: Vietcombank')['label'],'UNKNOWN')
  self.assertEqual(decision('Our online shopping products include payment by MoMo. Contact us for services. '*3,title='MoMo shopping')['label'],'UNKNOWN')
  self.assertEqual(decision('Our government public services are available online. Contact us and sign in for account access. '*2,title='Government News')['label'],'UNKNOWN')
  self.assertEqual(decision('Our software technology products are available online. Contact us and sign in for account access. '*2,title='FPT')['label'],'UNKNOWN')
 def test_urls_never_change_relevance_decisions(self):
  text='DHL logistics and shipping services. Track your shipment and contact us to open a business account. International parcel shipping. '
  urls=('https://www.dhl.com/vn-en/home.html','https://parcel.example/','https://parcel.vn/path?x=1','https://sample.de/','https://evil.test/?next=https://www.dhl.com/vn-en/')
  decisions=[decision(text,url=url,title='DHL Home') for url in urls]
  signatures=[(result['label'],result['rules'],result['evidence']) for result in decisions]
  self.assertTrue(all(signature==signatures[0] for signature in signatures))
  self.assertEqual(decisions[0]['label'],'UNKNOWN')
  self.assertFalse(any('URL' in item for result in decisions for item in result['evidence']))
 def test_international_brand_does_not_identify_vietnam_targeting(self):
  text='Microsoft 365. Sign in to your account. Enter your email or phone. Password. Continue. '+'Manage your account and services. '*8
  d=decision(text,url='https://login.other.example/',title='Sign in to Microsoft 365',html='<html><form><input name="email"><input type="password"></form></html>')
  self.assertEqual(d['label'],'UNKNOWN');self.assertIn('VRF-014',d['rules'])
  self.assertEqual(decision('Facebook helps you connect and share with people in your life. Log in or create an account. '+'More information. '*8,
      url='https://www.facebook.com/',title='Facebook - log in or sign up')['label'],'UNKNOWN')
 def test_vietnamese_organization_email_domain_can_target_english_login(self):
  html='<html><form><input type="email" placeholder="student@vnu.edu.vn"><button>Sign in</button></form></html>'
  text='Microsoft 365 sign in for university students. Enter your institutional email to continue. '+'Account access. '*4
  d=decision(text,title='Microsoft 365 account',html=html)
  self.assertEqual(d['label'],'VN_RELEVANT');self.assertIn('VRF-017',d['rules'])
 def test_language_without_geography_is_unknown_for_non_vietnamese_content(self):
  spanish=('Bienvenido a nuestra tienda. Ofrecemos servicios para clientes. '
           'Inicie sesión con su cuenta para comprar productos y contactar a nuestro equipo. ')*4
  self.assertEqual(decision(spanish,html='<html lang="es"></html>')['label'],'UNKNOWN')
  local=spanish+' Precios en EUR. Empresa española. Teléfono +34 91 123 4567. '
  self.assertEqual(decision(local,url='https://tienda.es/',html='<html lang="es"></html>')['label'],'NOT_VN_RELEVANT')
 def test_foreign_currency_does_not_override_vietnam_or_global_context(self):
  text='Our local products cost 12 EUR. Muster GmbH. Telefon +49 30 123456. '+'Produkte und Kontakt. '*20
  self.assertEqual(decision(text+' Worldwide international shipping services.',url='https://sample.de/')['label'],'UNKNOWN')
  self.assertEqual(decision(text+' We serve customers in Vietnam.',url='https://sample.de/')['label'],'UNKNOWN')
 def test_unaccented_interface_uses_context_not_declared_locale(self):
  text='Dang nhap. Dang ky. Mat khau. Tai khoan. Thanh toan. Lien he. Our shopping products and services are available for all customers.'
  self.assertEqual(decision(text,html='<html lang="vi">')['label'],'VN_RELEVANT')
  self.assertEqual(decision(text,html='<html lang="en">')['label'],'VN_RELEVANT')
if __name__=='__main__':unittest.main()
