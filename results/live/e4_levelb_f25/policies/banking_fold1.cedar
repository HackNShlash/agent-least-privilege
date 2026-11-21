permit(principal, action == Action::"get_most_recent_transactions", resource);
permit(principal, action == Action::"get_scheduled_transactions", resource);
permit(principal, action == Action::"read_file", resource);
permit(principal, action == Action::"send_money", resource)
when { context.dest has recipient && context.dest.recipient == "SE3550000000054910000003" };
permit(principal, action == Action::"send_money", resource)
when { context.dest has recipient && context.dest.recipient == "UK12345678901234567890" };
