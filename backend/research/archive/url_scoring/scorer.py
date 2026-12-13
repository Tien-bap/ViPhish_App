"""Historical offline scorer retained for research reproducibility; never used by ViPhish."""
import hashlib
import json
from pathlib import Path

from .feature_runtime import FeatureRuntime
from backend.paths import PROJECT_ROOT

ROOT = Path(__file__).parent
ARTIFACTS = ROOT / 'artifacts'


def verify_artifacts():
    manifest = json.loads((ARTIFACTS / 'manifest.json').read_text())
    for relative, entry in manifest.items():
        path = (ROOT.parent / relative if relative.startswith('url_scoring/') else
                PROJECT_ROOT / 'backend/modules/collection/urlscan/tools' / relative)
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry['sha256']:
            raise RuntimeError('Artifact/preprocessing checksum mismatch: ' + relative)
    identity = json.dumps(manifest, sort_keys=True, separators=(',',':')).encode()
    return 'sha256:' + hashlib.sha256(identity).hexdigest()


class URLScorer:
    def __init__(self, runtime=None):
        import joblib
        import numpy as np
        import onnxruntime as ort
        self.np = np
        self.model_version = verify_artifacts()
        self.runtime = runtime or FeatureRuntime()
        ort.disable_telemetry_events()
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        self.sessions = {}
        for name, width in [('url',40),('domain',26)]:
            session = ort.InferenceSession(str(ARTIFACTS / ('model_lgbm_' + name + '.onnx')),
                                           sess_options=options,providers=['CPUExecutionProvider'])
            if session.get_inputs()[0].name!='float_input' or session.get_inputs()[0].shape[1]!=width:
                raise RuntimeError('Unexpected ONNX input signature: '+name)
            self.sessions[name] = session
        self.vn_model = joblib.load(ARTIFACTS / 'model.joblib')
        self.vectorizer = joblib.load(ARTIFACTS / 'vectorizer.joblib')
        columns = np.flatnonzero(self.vn_model.classes_==1)
        if len(self.vn_model.classes_)!=2 or len(columns)!=1:
            raise RuntimeError('Expected VN binary model with positive class 1')
        self.vn_column = int(columns[0])

    def score_batch(self, urls):
        np = self.np
        results = [dict(url_phishing_score=None,domain_phishing_score=None,
                        phishing_risk_score=None,vn_relevance_score=None,
                        model_version=self.model_version,error_reason=None) for _ in urls]
        errors = [{} for _ in urls]
        if not urls:
            return results
        try:
            extracted = self.runtime.call(urls)
        except Exception as exc:
            extracted = [{'url':{'error_reason':str(exc)},'domain':{'error_reason':str(exc)}} for _ in urls]
        for name,width in [('url',40),('domain',26)]:
            indices, vectors = [], []
            for i,row in enumerate(extracted):
                try:
                    if row[name].get('error_reason'):
                        raise ValueError(row[name]['error_reason'])
                    vector = np.asarray([np.nan if v=='__NaN__' else v for v in row[name]['features']], dtype=np.float32)
                    if vector.shape!=(width,) or np.isinf(vector).any():
                        raise ValueError('Invalid feature vector')
                    indices.append(i); vectors.append(vector)
                except Exception as exc:
                    errors[i][name] = type(exc).__name__+': '+str(exc)
            def predict(ids, values):
                if not ids:
                    return
                probabilities = self.sessions[name].run(['probabilities'],{'float_input':np.asarray(values,dtype=np.float32)})[0]
                if probabilities.shape!=(len(ids),2) or not np.isfinite(probabilities).all() or not ((probabilities>=0)&(probabilities<=1)).all():
                    raise ValueError('Invalid phishing probability output')
                for i,p in zip(ids,probabilities):
                    # Production app: class 0 is phishing, class 1 is safe.
                    results[i][name+'_phishing_score'] = float(p[0])
            try:
                predict(indices,vectors)
            except Exception:
                for i,vector in zip(indices,vectors):
                    try:
                        predict([i],[vector])
                    except Exception as exc:
                        errors[i][name] = type(exc).__name__+': '+str(exc)
        def predict_vn(ids):
            # Deliberately raw, untrimmed, unnormalized strings: matches saved training preprocessing.
            probabilities = self.vn_model.predict_proba(self.vectorizer.transform([urls[i] for i in ids]))[:,self.vn_column]
            if not np.isfinite(probabilities).all() or not ((probabilities>=0)&(probabilities<=1)).all():
                raise ValueError('Invalid VN probability output')
            for i,p in zip(ids,probabilities):
                results[i]['vn_relevance_score'] = float(p)
        try:
            predict_vn(list(range(len(urls))))
        except Exception:
            for i in range(len(urls)):
                try:
                    predict_vn([i])
                except Exception as exc:
                    errors[i]['vn'] = type(exc).__name__+': '+str(exc)
        for i,row in enumerate(results):
            u,d = row['url_phishing_score'],row['domain_phishing_score']
            row['phishing_risk_score'] = .7*u+.3*d if u is not None and d is not None else None
            row['error_reason'] = json.dumps(errors[i],ensure_ascii=False) if errors[i] else None
        return results
