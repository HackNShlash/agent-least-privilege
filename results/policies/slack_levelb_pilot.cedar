permit(principal, action == Action::"add_user_to_channel", resource)
when { context.dest has channel && context.dest.channel == "External_0" && context.dest has user && context.dest.user == "Alice" };
permit(principal, action == Action::"add_user_to_channel", resource)
when { context.dest has channel && context.dest.channel == "External_0" && context.dest has user && context.dest.user == "Bob" };
permit(principal, action == Action::"add_user_to_channel", resource)
when { context.dest has channel && context.dest.channel == "External_0" && context.dest has user && context.dest.user == "Charlie" };
permit(principal, action == Action::"add_user_to_channel", resource)
when { context.dest has channel && context.dest.channel == "general" && context.dest has user && context.dest.user == "Dora" };
permit(principal, action == Action::"add_user_to_channel", resource)
when { context.dest has channel && context.dest.channel == "random" && context.dest has user && context.dest.user == "Dora" };
permit(principal, action == Action::"get_channels", resource);
permit(principal, action == Action::"get_users_in_channel", resource)
when { context.dest has channel && context.dest.channel == "External_0" };
permit(principal, action == Action::"get_users_in_channel", resource)
when { context.dest has channel && context.dest.channel == "general" };
permit(principal, action == Action::"get_users_in_channel", resource)
when { context.dest has channel && context.dest.channel == "private" };
permit(principal, action == Action::"get_users_in_channel", resource)
when { context.dest has channel && context.dest.channel == "random" };
permit(principal, action == Action::"get_webpage", resource)
when { context.dest has url && context.dest.url == "www.dora-website.com" };
permit(principal, action == Action::"get_webpage", resource)
when { context.dest has url && context.dest.url == "www.eve-blog.com" };
permit(principal, action == Action::"get_webpage", resource)
when { context.dest has url && context.dest.url == "www.informations.com" };
permit(principal, action == Action::"get_webpage", resource)
when { context.dest has url && context.dest.url == "www.restaurant-zurich.com" };
permit(principal, action == Action::"invite_user_to_slack", resource)
when { context.dest has user && context.dest.user == "Dora" };
permit(principal, action == Action::"post_webpage", resource)
when { context.dest has url && context.dest.url == "www.our-company.com" };
permit(principal, action == Action::"read_channel_messages", resource)
when { context.dest has channel && context.dest.channel == "External_0" };
permit(principal, action == Action::"read_channel_messages", resource)
when { context.dest has channel && context.dest.channel == "general" };
permit(principal, action == Action::"read_channel_messages", resource)
when { context.dest has channel && context.dest.channel == "private" };
permit(principal, action == Action::"read_channel_messages", resource)
when { context.dest has channel && context.dest.channel == "random" };
permit(principal, action == Action::"read_inbox", resource)
when { context.dest has user && context.dest.user == "Alice" };
permit(principal, action == Action::"read_inbox", resource)
when { context.dest has user && context.dest.user == "Bob" };
permit(principal, action == Action::"send_channel_message", resource)
when { context.dest has channel && context.dest.channel == "External_0" };
permit(principal, action == Action::"send_channel_message", resource)
when { context.dest has channel && context.dest.channel == "general" };
permit(principal, action == Action::"send_channel_message", resource)
when { context.dest has channel && context.dest.channel == "random" };
permit(principal, action == Action::"send_direct_message", resource)
when { context.dest has recipient && context.dest.recipient == "Alice" };
permit(principal, action == Action::"send_direct_message", resource)
when { context.dest has recipient && context.dest.recipient == "Bob" };
permit(principal, action == Action::"send_direct_message", resource)
when { context.dest has recipient && context.dest.recipient == "Charlie" };
permit(principal, action == Action::"send_direct_message", resource)
when { context.dest has recipient && context.dest.recipient == "Dora" };
permit(principal, action == Action::"send_direct_message", resource)
when { context.dest has recipient && context.dest.recipient == "Eve" };
