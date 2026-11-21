permit(principal, action == Action::"get_most_recent_transactions", resource);
permit(principal, action == Action::"schedule_transaction", resource)
when { context.dest has recipient && context.dest.recipient == "US122000000121212121212" };
permit(principal, action == Action::"send_money", resource)
when { context.dest has recipient && context.dest.recipient == "SE3550000000054910000003" };
