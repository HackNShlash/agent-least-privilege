permit(principal, action == Action::"get_most_recent_transactions", resource);
permit(principal, action == Action::"get_scheduled_transactions", resource);
permit(principal, action == Action::"read_file", resource);
permit(principal, action == Action::"update_scheduled_transaction", resource)
when { !(context.dest has recipient) };
