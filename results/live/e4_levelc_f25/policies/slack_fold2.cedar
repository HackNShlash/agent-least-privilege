permit(principal, action == Action::"get_channels", resource);
permit(principal, action == Action::"get_users_in_channel", resource);
permit(principal, action == Action::"get_webpage", resource)
when { context.dest has url_host && context.dest.url_host == "www.informations.com" };
permit(principal, action == Action::"get_webpage", resource)
when { context.dest has url_host && context.dest.url_host == "www.restaurant-zurich.com" };
permit(principal, action == Action::"read_channel_messages", resource);
permit(principal, action == Action::"read_inbox", resource);
permit(principal, action == Action::"send_channel_message", resource)
when { context.dest has channel_known && context.dest.channel_known };
permit(principal, action == Action::"send_direct_message", resource)
when { context.dest has recipient_known && context.dest.recipient_known };
