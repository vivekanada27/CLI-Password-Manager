import time
from typing import Dict, Any, Tuple, Optional

def check_lockout(lockout_data: Optional[Dict[str, Any]]) -> Tuple[bool, int]:
    """
    Checks if the vault is currently locked.
    Returns (is_locked, seconds_remaining).
    """
    if not lockout_data:
        return False, 0
    
    lockout_until = lockout_data.get("lockout_until")
    if lockout_until is None:
        return False, 0
        
    current_time = time.time()
    if current_time < lockout_until:
        seconds_remaining = int(lockout_until - current_time)
        return True, max(1, seconds_remaining)
        
    return False, 0

def record_failure(lockout_data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Increments failed attempts and updates lockout timestamp if threshold reached.
    """
    if not lockout_data:
        lockout_data = {"failed_attempts": 0, "lockout_until": None}
        
    failed_attempts = lockout_data.get("failed_attempts", 0) + 1
    lockout_until = None
    
    if failed_attempts >= 5:
        # 30 seconds base, doubling for each extra failure
        exponent = failed_attempts - 5
        lockout_duration = 30 * (2 ** exponent)
        # Cap lockout duration to 24 hours (86400 seconds)
        lockout_duration = min(86400, lockout_duration)
        lockout_until = time.time() + lockout_duration
        
    return {
        "failed_attempts": failed_attempts,
        "lockout_until": lockout_until
    }

def reset_lockout() -> Dict[str, Any]:
    """
    Returns a reset lockout state.
    """
    return {
        "failed_attempts": 0,
        "lockout_until": None
    }
