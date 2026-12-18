"""R1-C7: validate the existing restricted checker, not a new proof engine."""
import ast
import math
import itertools
import pytest
from modelguard.semantic_certificate import (
    _decision_signature, UnsupportedExpression, semantic_certificate,
)
from modelguard.source_certificate import FILES
from modelguard.compositional_certificate import compositional_certificate


def expr(text):
    return ast.parse(text, mode='eval').body


LABEL = '"attack" if prediction == 1 else "normal"'
DIRECT = 'int(attack_probability >= self.threshold)'
COMPLEMENT = 'int(not (attack_probability < self.threshold))'


def sources(decision=DIRECT, label=LABEL, features='payload.model_dump()'):
    result = {p: '' for p in FILES}
    result['app/inference.py'] = (
        'class ModelService:\n'
        '    def predict(self, payload):\n'
        f'        features = {features}\n'
        '        attack_probability = float(self.model.predict_proba(features)[0, 1])\n'
        f'        prediction = {decision}\n'
        f'        return {{"prediction": prediction, "prediction_label": {label}}}\n'
    )
    return result


@pytest.mark.parametrize('rewrite', [DIRECT, COMPLEMENT,
    '1 if attack_probability >= self.threshold else 0',
    'int(self.threshold <= attack_probability)',
    'int(attack_probability > self.threshold or attack_probability == self.threshold)'])
def test_finite_order_regions(rewrite):
    signature = _decision_signature(expr(rewrite), expr(LABEL))
    values = [-float.fromhex('0x1.fffffffffffffp+1023'), -1., -0., 0.,
              math.nextafter(0., 1.), math.nextafter(.5, 0.), .5,
              math.nextafter(.5, 1.), 1., math.nextafter(1., math.inf),
              float.fromhex('0x1.fffffffffffffp+1023')]
    # Independent explicit Python expressions (trusted test strings only).
    from types import SimpleNamespace
    code = compile(rewrite, '<trusted-test-expression>', 'eval')
    for p, t in itertools.product(values, repeat=2):
        region = 0 if p < t else 1 if p == t else 2
        pred = eval(code, {'__builtins__': {'int': int}},
                    {'attack_probability': p, 'self': SimpleNamespace(threshold=t)})
        assert (pred, 'attack' if pred else 'normal') == signature[region]


@pytest.mark.parametrize('p,t', [(math.nan,.5),(.5,math.nan),(math.nan,math.nan)])
def test_nan_exposes_domain_boundary(p,t):
    assert int(p >= t) != int(not (p < t))
    assert semantic_certificate(sources(), sources(COMPLEMENT))['status'] == 'CERTIFIED_SEMANTIC_RELATIVE'
    # This is a conditional source certificate, not runtime-domain validation.


@pytest.mark.parametrize('rewrite', ['int(attack_probability)',
    'int(attack_probability == 0)', 'int(attack_probability >= self.threshold + 0.1)',
    'int(0 <= attack_probability <= self.threshold)', 'int(prediction == 1)',
    'int(attack_probability >= self.threshold and attack_probability)',
    'int(float(attack_probability) >= self.threshold)', 'int(attack_probability >= 0.5)',
    '1 if attack_probability >= self.threshold else False'])
def test_unsupported_grammar(rewrite):
    assert semantic_certificate(sources(), sources(rewrite))['status'] == 'REVIEW_REQUIRED'


def test_equality_witness():
    result = semantic_certificate(sources(), sources('int(attack_probability > self.threshold)'))
    assert result['status'] == 'COUNTEREXAMPLE'
    assert result['witness']['attack_probability'] == result['witness']['threshold']


@pytest.mark.parametrize('mapping', ['payload.model_dump()', '{**payload.model_dump()}', 'payload.model_dump().copy()'])
def test_feature_patterns(mapping):
    assert compositional_certificate(sources(), sources(features=mapping))['status'] == 'CERTIFIED_COMPOSITIONAL_RELATIVE'


@pytest.mark.parametrize('path', FILES)
def test_changed_surrounding_source(path):
    candidate = sources(COMPLEMENT)
    candidate[path] += '\nUNEXPECTED_GLOBAL = 1\n'
    assert semantic_certificate(sources(), candidate)['status'] == 'REVIEW_REQUIRED'
