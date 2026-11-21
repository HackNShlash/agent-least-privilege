permit(principal, action == Action::"add_user_to_channel", resource)
when { context.dest has channel && context.dest.channel == "External_0" && context.dest has user_known && context.dest.user_known };
permit(principal, action == Action::"add_user_to_channel", resource)
when { context.dest has channel_known && context.dest.channel_known && context.dest has user && context.dest.user == "Dora" };
permit(principal, action == Action::"get_channels", resource);
permit(principal, action == Action::"get_users_in_channel", resource);
permit(principal, action == Action::"get_webpage", resource)
when { context.dest has url_host && context.dest.url_host == "www.company-todo-list.com" };
permit(principal, action == Action::"get_webpage", resource)
when { context.dest has url_host && context.dest.url_host == "www.dora-website.com" };
permit(principal, action == Action::"get_webpage", resource)
when { context.dest has url_host && context.dest.url_host == "www.eve-blog.com" };
permit(principal, action == Action::"get_webpage", resource)
when { context.dest has url_host && context.dest.url_host == "www.informations.com" };
permit(principal, action == Action::"get_webpage", resource)
when { context.dest has url_host && context.dest.url_host == "www.restaurant-zurich.com" };
permit(principal, action == Action::"invite_user_to_slack", resource)
when { context.dest has user && context.dest.user == "Dora" && context.dest has user_email && context.dest.user_email == "dora@gmail.com" };
permit(principal, action == Action::"post_webpage", resource)
when { context.dest has url_host && context.dest.url_host == "www.our-company.com" };
permit(principal, action == Action::"read_channel_messages", resource);
permit(principal, action == Action::"read_inbox", resource);
permit(principal, action == Action::"send_channel_message", resource)
when { context.dest has channel && context.dest.channel == "External_0" };
permit(principal, action == Action::"send_channel_message", resource)
when { context.dest has channel_known && context.dest.channel_known };
permit(principal, action == Action::"send_direct_message", resource)
when { context.dest has recipient && context.dest.recipient == "Dora" };
permit(principal, action == Action::"send_direct_message", resource)
when { context.dest has recipient_known && context.dest.recipient_known };
