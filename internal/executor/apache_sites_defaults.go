package executor

// IP addresses cannot be panel website domains. Keep this first virtual host
// independent of every website so an unknown or removed Host has no fallback
// to another site's document root or PHP handler.
const apacheDefaultDenyVirtualHost = "<VirtualHost 127.0.0.1:19080>\n  ServerName 127.0.0.1\n  <Location />\n    Require all denied\n  </Location>\n</VirtualHost>\n"
