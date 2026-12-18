"""Compare declared dependencies with independently discovered import closure."""
def validate(declared, discovered, declared_context=(), required_context=()):
    declared, found = set(declared), set(discovered['files'])
    missing = sorted(found-declared)
    context_missing = sorted(set(required_context)-set(declared_context))
    return {'missing_static': missing, 'additional_declared': sorted(declared-found),
            'missing_context': context_missing, 'unresolved': discovered['unresolved'],
            'inventory_consistent_with_discovery': not (missing or context_missing or discovered['unresolved']),
            'coverage_established': False, 'decision': 'REVIEW_REQUIRED'}
