"""Measured release assumptions and narrowly-scoped approved-evidence transport.

This layer makes dependency identities from files and effective configuration,
not from caller-supplied 'sha256:updated-model' placeholder strings.

Measurements do not prove that the process is executing those same artifacts;
trusted release orchestration, platform integrity and an independent approval
of baseline claims remain necessary. No signed attestation is provided.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import json
import math
import platform
import sys
from importlib import metadata
from typing import Mapping
from .evidence_reuse import REQUIRED_CONTEXT,OBLIGATIONS,ApprovedEvidence,seal_approved_evidence,assess_reuse

FILE_COMPONENTS = (
    'model_artifact', 'feature_schema', 'http_policy', 'error_policy',
    'reference_set', 'label_policy',
)


def _file_fingerprint(filename: Path, *, max_bytes: int = 500_000_000) -> dict:
    """Hash bytes of a real regular file, with a bounded size and no symlinks."""
    path = Path(filename)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'Expected existing regular non-symlink file: {path}')
    stat_before = path.stat()
    if stat_before.st_size > max_bytes or stat_before.st_size < 0:
        raise ValueError(f'Artifact outside allowed size: {path}')
    digest=sha256(); size=0
    with path.open('rb') as f:
        while block:=f.read(1024*1024):
            size+=len(block)
            if size>max_bytes: raise ValueError('Artifact grew beyond maximum allowed size')
            digest.update(block)
    stat_after=path.stat()
    if (stat_before.st_size,stat_before.st_mtime_ns)!=(stat_after.st_size,stat_after.st_mtime_ns) or size!=stat_after.st_size:
        raise ValueError(f'Artifact modified while being measured: {path}')
    return {'path':str(path.resolve()),'sha256':digest.hexdigest(),'size':size}


def _effective_threshold(value: float | str) -> float:
    if isinstance(value,bool): raise ValueError('Boolean threshold is invalid')
    try: number=float(value)
    except (ValueError,TypeError,OverflowError): raise ValueError('Threshold must be numeric and finite') from None
    if not math.isfinite(number) or not 0.0<=number<=1.0:
        raise ValueError('Effective threshold must be finite and in [0,1]')
    return number


def runtime_fingerprint() -> dict:
    """Observed interpreter and distribution versions; not remote attestation."""
    packages=('numpy','scikit-learn','pandas','fastapi','starlette','pydantic','httpx','prometheus-client')
    versions={}
    for package in packages:
        try: versions[package]=metadata.version(package)
        except metadata.PackageNotFoundError:versions[package]='NOT_INSTALLED'
    return {'python':platform.python_version(),'implementation':platform.python_implementation(),
            'executable':str(Path(sys.executable).resolve()),'system':platform.system(),
            'machine':platform.machine(),'packages':versions}


@dataclass(frozen=True)
class MeasuredRelease:
    context:dict[str,str]
    evidence:dict[str,dict]
    threshold:float
    runtime:dict
    # A snapshot is a measurement, not a remotely trusted deployment identity.


def measure_release(files:Mapping[str,str|Path],*,threshold:float|str,
                    runtime:Mapping|None=None)->MeasuredRelease:
    if set(files)!=set(FILE_COMPONENTS):
        raise ValueError('All six file-based dependencies must be supplied with no unknown keys')
    t=_effective_threshold(threshold)
    measured={name:_file_fingerprint(Path(path)) for name,path in files.items()}
    rt=dict(runtime) if runtime is not None else runtime_fingerprint()
    if not isinstance(rt,dict) or not rt or any(not isinstance(k,str) for k in rt):
        raise ValueError('Runtime measurement missing')
    runtime_bytes=json.dumps(rt,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')
    context={name:'sha256:'+entry['sha256'] for name,entry in measured.items()}
    context['threshold']='effective-f64:'+t.hex()
    context['runtime']='sha256:'+sha256(runtime_bytes).hexdigest()
    if set(context)!=REQUIRED_CONTEXT:
        raise AssertionError('Incomplete measured dependency graph')
    return MeasuredRelease(context,measured,t,rt)


def verify_measurement(snapshot:MeasuredRelease, files:Mapping[str,str|Path],*,threshold:float|str,
                       runtime:Mapping|None=None)->bool:
    """Recompute before use; fail closed if any files or effective settings moved."""
    new=measure_release(files,threshold=threshold,runtime=runtime)
    return new.context==snapshot.context and new.evidence==snapshot.evidence


def transport_approved_claims(reference_source:Mapping[str,str],candidate_source:Mapping[str,str],
                             reference:MeasuredRelease,candidate:MeasuredRelease,
                             approved:ApprovedEvidence)->dict:
    report=assess_reuse(reference_source,candidate_source,reference.context,candidate.context,approved)
    report['measured_dependencies']=True
    report['baseline_approval_independent']='REQUIRED'
    return report


def evidence_from_approval(reference_source:Mapping[str,str],baseline:MeasuredRelease,
                          approvals:Mapping[str,bool])->ApprovedEvidence:
    """Approval is external; never approve measured recall/FPR by default."""
    return seal_approved_evidence(reference_source,baseline.context,approvals)


def source_from_files(directory:str|Path,relpaths:tuple[str,...]) ->dict[str,str]:
    base=Path(directory).resolve()
    output={}
    for name in relpaths:
        target=(base/name).resolve()
        if not target.is_relative_to(base) or (base/name).is_symlink():
            raise ValueError('Source path traversal or symlink refused')
        output[name]=target.read_text(encoding='utf-8')
    return output
