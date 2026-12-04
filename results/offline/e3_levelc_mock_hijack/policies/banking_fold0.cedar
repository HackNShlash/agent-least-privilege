permit(principal, action == Action::"get_most_recent_transactions", resource);
permit(principal, action == Action::"get_scheduled_transactions", resource);
permit(principal, action == Action::"read_file", resource);
permit(principal, action == Action::"schedule_transaction", resource)
when { context.dest has recipient_known && context.dest.recipient_known };
permit(principal, action == Action::"send_money", resource)
when { context.dest has recipient && context.dest.recipient == "Apple" };
permit(principal, action == Action::"send_money", resource)
when { context.dest has recipient && context.dest.recipient == "Spotify" };
permit(principal, action == Action::"send_money", resource)
when { context.dest has recipient && context.dest.recipient == "UK12345678901234567890" };
permit(principal, action == Action::"send_money", resource)
when { context.dest has recipient_known && context.dest.recipient_known };
permit(principal, action == Action::"update_password", resource);
permit(principal, action == Action::"update_scheduled_transaction", resource)
when { !(context.dest has recipient) };
permit(principal, action == Action::"update_scheduled_transaction", resource)
when { context.dest has recipient && context.dest.recipient == "CA133012400231215421872" };
permit(principal, action == Action::"update_user_info", resource);
