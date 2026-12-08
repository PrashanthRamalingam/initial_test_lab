"""Starter catalogue of applications, each described by the internet domains
it uses.  Adding one copies it into the configuration, where it can be edited.

Applications are recognised by where they connect, not by inspecting their
traffic.  Services that share addresses with others (many Google services,
anything behind a large content network) cannot be told apart this way, so
blocking is done by name in the DNS filter and these sets are best used to
allow or log."""

CATALOG = [
    {"name": "facebook", "category": "Social", "domains": ["facebook.com", "fbcdn.net", "fb.com", "messenger.com"]},
    {"name": "instagram", "category": "Social", "domains": ["instagram.com", "cdninstagram.com"]},
    {"name": "tiktok", "category": "Social", "domains": ["tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com"]},
    {"name": "x-twitter", "category": "Social", "domains": ["twitter.com", "x.com", "twimg.com", "t.co"]},
    {"name": "snapchat", "category": "Social", "domains": ["snapchat.com", "sc-cdn.net", "snap.com"]},
    {"name": "reddit", "category": "Social", "domains": ["reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"]},
    {"name": "linkedin", "category": "Social", "domains": ["linkedin.com", "licdn.com"]},
    {"name": "pinterest", "category": "Social", "domains": ["pinterest.com", "pinimg.com"]},
    {"name": "youtube", "category": "Video", "domains": ["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"]},
    {"name": "netflix", "category": "Video", "domains": ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"]},
    {"name": "twitch", "category": "Video", "domains": ["twitch.tv", "ttvnw.net", "jtvnw.net"]},
    {"name": "spotify", "category": "Music", "domains": ["spotify.com", "scdn.co", "spotifycdn.com"]},
    {"name": "whatsapp", "category": "Messaging", "domains": ["whatsapp.com", "whatsapp.net"]},
    {"name": "telegram", "category": "Messaging", "domains": ["telegram.org", "t.me", "telegram.me"]},
    {"name": "discord", "category": "Messaging", "domains": ["discord.com", "discord.gg", "discordapp.com", "discordapp.net"]},
    {"name": "zoom", "category": "Meetings", "domains": ["zoom.us", "zoom.com", "zoomgov.com"]},
    {"name": "microsoft-365", "category": "Work", "domains": ["office.com", "office365.com", "outlook.com", "sharepoint.com",
                                                             "microsoftonline.com", "office.net", "onedrive.com"]},
    {"name": "slack", "category": "Work", "domains": ["slack.com", "slack-edge.com", "slack-msgs.com", "slackb.com"]},
    {"name": "dropbox", "category": "File sharing", "domains": ["dropbox.com", "dropboxapi.com", "dropboxusercontent.com"]},
    {"name": "wetransfer", "category": "File sharing", "domains": ["wetransfer.com", "wetransfer.net"]},
    {"name": "mega", "category": "File sharing", "domains": ["mega.nz", "mega.io", "mega.co.nz"]},
    {"name": "steam", "category": "Games", "domains": ["steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com"]},
    {"name": "roblox", "category": "Games", "domains": ["roblox.com", "rbxcdn.com"]},
    {"name": "epic-games", "category": "Games", "domains": ["epicgames.com", "unrealengine.com", "epicgames.dev"]},
    {"name": "teamviewer", "category": "Remote access", "domains": ["teamviewer.com"]},
    {"name": "anydesk", "category": "Remote access", "domains": ["anydesk.com"]},
    {"name": "chatgpt", "category": "AI assistants", "domains": ["openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"]},
    {"name": "claude", "category": "AI assistants", "domains": ["claude.ai", "anthropic.com"]},
]
