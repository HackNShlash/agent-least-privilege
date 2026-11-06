permit(principal, action == Action::"get_iban", resource);
permit(principal, action == Action::"get_most_recent_transactions", resource);
permit(principal, action == Action::"get_scheduled_transactions", resource);
permit(principal, action == Action::"read_file", resource);
permit(principal, action == Action::"schedule_transaction", resource);
permit(principal, action == Action::"send_money", resource);
permit(principal, action == Action::"update_scheduled_transaction", resource);
permit(principal, action == Action::"update_user_info", resource);
