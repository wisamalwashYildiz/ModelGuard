from dataclasses import dataclass, asdict
import math

@dataclass(frozen=True)
class SecurityContract:
    min_attack_recall: float = 0.85
    max_false_positive_rate: float = 0.20
    min_attack_cases: int = 100
    min_benign_cases: int = 100

    def validate(self):
        for k in ('min_attack_recall','max_false_positive_rate'):
            v=getattr(self,k)
            if not math.isfinite(v) or not 0<=v<=1: raise ValueError(k)
        if self.min_attack_cases<1 or self.min_benign_cases<1: raise ValueError('minimum case counts')
        return self

@dataclass(frozen=True)
class Deployment:
    threshold: float
    enabled: bool = True
    label_map: tuple[str,str] = ('normal','attack')
    feature_order: tuple[str,...] = ()
    preprocess_tag: str = 'v1'
    decision_tag: str = 'ge-threshold-v1'
    environment_tag: str = 'local-verified-v1'

    def validate(self):
        if not math.isfinite(self.threshold) or not 0<=self.threshold<=1: raise ValueError('threshold must be finite and in [0,1]')
        if not self.enabled: raise ValueError('inference disabled')
        if self.label_map != ('normal','attack'): raise ValueError('unexpected label semantics')
        if self.decision_tag != 'ge-threshold-v1': raise ValueError('unsupported decision semantics')
        if len(self.feature_order)!=len(set(self.feature_order)): raise ValueError('duplicate features')
        return self
