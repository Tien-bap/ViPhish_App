"""Targeted contracts for explainable CQF rules and evidence guards."""
import json
import tempfile
import unittest
from pathlib import Path
from backend.repositories.cqf import (
    DECISIONS, LABELS, ENGINE_REVISION, RULES, classify_dom, enabled_rule_ids,
    resolve_rule_votes, rules_payload, set_rule_enabled,
    screenshot_features,
)

def dom(text='OK', **changes):
    value={'title':'Status','visible_text':text,'structure':[{'tag':'html'},{'tag':'body'}],
           'links':[],'inputs':[],'forms':[],'buttons':[],'meta':[],'truncated':False}
    value.update(changes)
    return value

def evidence(**changes):
    value={'html_available':True,'text_available':True,'text_matches_dom':True,
           'evidence_quality':{},'screenshot_features':{'screenshot_std':0.,'screenshot_entropy':0.,'screenshot_uniform':1.}}
    value.update(changes)
    return value

class CQFTests(unittest.TestCase):
    def test_tristate_and_official_rules_contract(self):
        self.assertEqual(ENGINE_REVISION,'cqf-diagnostic-explainable-v2')
        self.assertEqual(DECISIONS,LABELS|{'UNKNOWN'})
        self.assertEqual(len(RULES),23)
        self.assertEqual(len({r['id'] for r in RULES}),len(RULES))
        self.assertTrue(any(r['label']=='HAS_QUALITY' for r in RULES))
        for rule in RULES:
            self.assertTrue(all(t['feature'] not in {'url','domain','hostname'} for t in rule['terms']))
            self.assertTrue(rule['evaluation_basis'].startswith('retrospective_group_audit'))

    def test_missing_truncated_and_inconsistent_artifacts_abstain(self):
        for candidate,ev in [(None,evidence()),({},evidence()),(dom(truncated=True),evidence()),
                (dom(),None),(dom(),evidence(html_available=False)),(dom(),evidence(text_available=False)),
                (dom(),evidence(text_matches_dom=False)),(dom(inputs=None),evidence())]:
            with self.subTest(dom=candidate,evidence=ev):
                self.assertEqual(classify_dom(candidate,ev)['label'],'UNKNOWN')

    def test_low_detail_without_inputs_votes_no_with_trace(self):
        self.assertEqual(classify_dom(dom(),evidence()),{'label':'NO_QUALITY','reason':'CQF-O001'})

    def test_missing_visual_features_abstains_not_inferred_blank(self):
        self.assertEqual(classify_dom(dom(),evidence(screenshot_features={}))['label'],'UNKNOWN')

    def test_interaction_can_protect_simple_screen(self):
        page=dom(inputs=[{'type':'password'}])
        self.assertEqual(classify_dom(page,evidence())['label'],'HAS_QUALITY')

    def test_visual_content_with_no_placeholder_votes_has(self):
        ev=evidence(screenshot_features={'screenshot_std':40.,'screenshot_entropy':6.,'screenshot_uniform':.1})
        self.assertEqual(classify_dom(dom('Useful content'),ev)['label'],'HAS_QUALITY')
        self.assertEqual(classify_dom(dom('This site is under construction'),ev)['label'],'UNKNOWN')

    def test_diagnostic_negative_explicitly_excludes_positive_vote(self):
        page=dom('Sorry, you have been blocked. Why have I been blocked? Cloudflare Ray ID: sample')
        ev=evidence(screenshot_features={'screenshot_std':40.,'screenshot_entropy':6.,'screenshot_uniform':.1})
        result=classify_dom(page,ev)
        self.assertEqual(result,{'label':'NO_QUALITY','reason':'CQF-D001'})
        # Disabling the negative does not erase the blocker evidence in positive conditions.
        self.assertEqual(classify_dom(page,ev,{r['id'] for r in RULES}-{'CQF-D001'})['label'],'UNKNOWN')

    def test_auth_links_protect_login_without_inputs(self):
        page=dom('Sign in with Google. Sign in with email.',title='Sign in',links=[{'text':'Sign in with Google'},{'text':'Sign in with email'}])
        ev=evidence(screenshot_features={'screenshot_std':18.,'screenshot_entropy':1.47,'screenshot_uniform':.85})
        self.assertEqual(classify_dom(page,ev),{'label':'HAS_QUALITY','reason':'CQF-D008'})

    def test_failed_placeholder_candidate_is_not_active(self):
        self.assertNotIn('CQF-D006',{r['id'] for r in RULES})

    def test_exact_numeric_boundary_and_disabled_rules(self):
        ev=evidence(screenshot_features={'screenshot_std':5.982902883632495,'screenshot_entropy':0.,'screenshot_uniform':1.})
        self.assertEqual(classify_dom(dom(),ev,{'CQF-O001'})['label'],'NO_QUALITY')
        ev['screenshot_features']['screenshot_std']+=.000001
        self.assertEqual(classify_dom(dom(),ev,{'CQF-O001'})['label'],'UNKNOWN')
        self.assertEqual(classify_dom(dom(),evidence(),set())['label'],'UNKNOWN')

    def test_conflict_abstains(self):
        self.assertEqual(resolve_rule_votes({'yes'},{'no'}),{'label':'UNKNOWN','reason':'RULE_CONFLICT'})

    def test_exact_403_error_overrides_visual_has_but_real_page_survives(self):
        visual=evidence(navigation_status=403,screenshot_features={'screenshot_std':40.,'screenshot_entropy':2.,'screenshot_uniform':.4})
        self.assertEqual(classify_dom(dom('403\nForbidden',title='403 Forbidden'),visual),
                         {'label':'NO_QUALITY','reason':'CQF-D009'})
        self.assertEqual(classify_dom(dom('Movies, TV Shows, Overview and cast',title='Movie page'),visual)['label'],'HAS_QUALITY')

    def test_technical_domain_and_maintenance_are_diagnostic_no(self):
        visual=evidence(navigation_status=428,screenshot_features={'screenshot_std':40.,'screenshot_entropy':6.,'screenshot_uniform':.1})
        self.assertEqual(classify_dom(dom('428 Technical Domain. A technical domain is designed for testing.',title='428 Technical Domain'),visual),
                         {'label':'NO_QUALITY','reason':'CQF-D010'})
        maintenance=dom('Site is undergoing maintenance. Site will be available soon.',title='Site under maintenance',inputs=[{'type':'text'}])
        self.assertEqual(classify_dom(maintenance,evidence())['label'],'NO_QUALITY')

    def test_rich_interactive_page_with_bad_screenshot_abstains(self):
        page=dom('Useful content '*100,links=[{'text':'Page'}]*20,
                 inputs=[{'type':'hidden'}]*3,structure=[{'tag':'div'}]*30)
        self.assertEqual(classify_dom(page,evidence())['label'],'UNKNOWN')

    def test_partial_resource_failure_can_preserve_a_rendered_login(self):
        page=dom('Sign in',inputs=[{'type':'password'}],forms=[{'action':'/login'}])
        ev=evidence(capture_status='PARTIAL',evidence_quality={'resource_failure':True})
        self.assertEqual(classify_dom(page,ev)['label'],'HAS_QUALITY')

    def test_network_error_abstains_without_core_artifacts(self):
        page=dom('ERR_NAME_NOT_RESOLVED',title='This site can’t be reached')
        self.assertEqual(classify_dom(page,evidence(html_available=False))['label'],'UNKNOWN')
        self.assertEqual(classify_dom(page,evidence(text_available=False))['label'],'UNKNOWN')

    def test_default_nginx_and_image_or_javascript_content(self):
        self.assertEqual(classify_dom(dom('Welcome to nginx! Further configuration is required.'),evidence())['label'],'NO_QUALITY')
        visual=evidence(screenshot_features={'screenshot_std':40.,'screenshot_entropy':6.,'screenshot_uniform':.1})
        self.assertEqual(classify_dom(dom('Photo gallery',structure=[{'tag':'img'}]*12),visual)['label'],'HAS_QUALITY')
        self.assertEqual(classify_dom(dom('Interactive application',structure=[{'tag':'script'},{'tag':'div'}]),visual)['label'],'HAS_QUALITY')

    def test_real_rule_conflict_keeps_unknown(self):
        page=dom('Sign in with Google. Sign in with email.',title='Sign in',
                 links=[{'text':'Sign in with Google'},{'text':'Sign in with email'}])
        self.assertEqual(classify_dom(page,evidence()),{'label':'UNKNOWN','reason':'RULE_CONFLICT'})

    def test_toggle_persists_and_legacy_configuration_does_not_activate_rules(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'settings.json'
            path.write_text(json.dumps({'enabled':{'CQF-R001':False,'CQF-R002':True}}))
            ids={r['id'] for r in RULES}
            self.assertEqual(enabled_rule_ids(path),ids-{'CQF-O002'})
            set_rule_enabled('CQF-O001',False,path)
            self.assertNotIn('CQF-R001',json.loads(path.read_text())['enabled'])
            self.assertEqual(enabled_rule_ids(path),ids-{'CQF-O001','CQF-O002'})
            self.assertEqual(classify_dom(dom(),evidence(),enabled_rule_ids(path))['label'],'UNKNOWN')
            self.assertFalse(next(r for r in rules_payload(path) if r['id']=='CQF-O001')['enabled'])

    def test_malformed_settings_fail_clearly_without_overwriting_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'settings.json';raw='{"enabled":{"CQF-O001":"yes"}}'
            path.write_text(raw)
            with self.assertRaisesRegex(ValueError,'CQF settings file'):
                enabled_rule_ids(path)
            self.assertEqual(path.read_text(),raw)

    def test_screenshot_extraction_matches_expected_uniform_image(self):
        from PIL import Image
        self.assertEqual(screenshot_features(None),{})
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'image.png';Image.new('RGB',(40,40),'white').save(path)
            self.assertEqual(screenshot_features(path),{'screenshot_std':0.,'screenshot_entropy':0.,'screenshot_uniform':1.})
            path.write_bytes(b'not an image')
            self.assertEqual(screenshot_features(path),{})

if __name__=='__main__':unittest.main()
