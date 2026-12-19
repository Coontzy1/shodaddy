TIER1 = [
    ("expired_certs", 'ssl.cert.expired:true hostname:"*.{domain}"'),
    ("directory_listing", 'http.title:"Directory Listing" hostname:"*.{domain}"'),
    ("index_of", 'http.title:"Index of /" hostname:"*.{domain}"'),
    ("phpinfo", 'http.title:"phpinfo()" hostname:"*.{domain}"'),
    ("swagger", 'http.title:"Swagger UI" hostname:"*.{domain}"'),
    ("jenkins", "http.favicon.hash:81586312 hostname:\"*.{domain}\""),
    ("kubernetes", 'product:"Kubernetes" hostname:"*.{domain}"'),
    ("docker", 'product:"Docker" hostname:"*.{domain}"'),
    ("elasticsearch", 'product:"Elastic" hostname:"*.{domain}"'),
    ("grafana", 'http.title:"Grafana" hostname:"*.{domain}"'),
    ("gitlab", 'http.title:"GitLab" hostname:"*.{domain}"'),
    ("ftp_anon", '"Anonymous access allowed" ftp hostname:"*.{domain}"'),
    ("default_password", '"default password" hostname:"*.{domain}"'),
    ("wp_config", 'http.html:"The wp-config.php creation script" hostname:"*.{domain}"'),
]

TIER2 = [
    ("apache_status", 'http.title:"Apache Status" hostname:"*.{domain}"'),
    ("spring_boot", 'http.title:"Whitelabel Error Page" hostname:"*.{domain}"'),
    ("jira", 'http.title:"System Dashboard - Jira" hostname:"*.{domain}"'),
    ("confluence", 'http.title:"Confluence" hostname:"*.{domain}"'),
    ("kibana", 'http.title:"Kibana" hostname:"*.{domain}"'),
    ("rabbitmq", 'product:"RabbitMQ" hostname:"*.{domain}"'),
    ("prometheus", 'http.title:"Prometheus" hostname:"*.{domain}"'),
    ("splunk", 'product:"Splunkd" hostname:"*.{domain}"'),
    ("sonarqube", 'http.title:"SonarQube" hostname:"*.{domain}"'),
    ("mongo_express", 'http.title:"Mongo Express" hostname:"*.{domain}"'),
    ("adminer", 'http.title:"Login - Adminer" hostname:"*.{domain}"'),
    ("smb_open", '"Authentication: disabled" port:445 hostname:"*.{domain}"'),
    ("s3_bucket", 'X-Amz-Bucket-Region hostname:"*.{domain}"'),
    ("citrix", 'http.title:"citrix gateway" hostname:"*.{domain}"'),
    ("node_exporter", 'http.title:"Node Exporter" hostname:"*.{domain}"'),
]

SSL_PIVOTS = [
    ('ssl_domain', 'ssl:"{domain}"'),
    ('ssl_cn', 'ssl.cert.subject.cn:"{domain}"'),
    ('ssl_wildcard', 'ssl.cert.subject.cn:"*.{domain}"'),
]
