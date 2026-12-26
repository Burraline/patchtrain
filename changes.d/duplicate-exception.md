- Changed: `exception add` refuses an exception identical to one still in
  force, with the new code `EXCEPTION_ALREADY_ACTIVE`, and names the one
  in force. To change its reason, approver or expiry, revoke it and add
  the new one.
