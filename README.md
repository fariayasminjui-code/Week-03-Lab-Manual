**Apache Log Analysis with Linux CLI Tools**

A cybersecurity lab project demonstrating Apache access-log analysis
using Linux command-line tools in Parrot OS.

**Tools Used**

wget, awk, grep, sort, uniq, wc, cut, tr, and sed.

**Dataset**

*Download the sample Apache log:*

wget -O access.log "https://raw.githubusercontent.com/elastic/examples/master/Common%20Data%20Formats/apache_logs/apache_logs"

**Analysis Commands**

# Total log entries
wc -l access.log

# Unique client IPs
awk '{print $1}' access.log | sort -u | wc -l

# Most active IPs
awk '{print $1}' access.log | sort | uniq -c | sort -rn | head -10

# HTTP status-code counts
awk '{print $9}' access.log | sort | uniq -c | sort -rn

# Find 404 URLs
awk '$9 == 404 {print $7}' access.log | sort | uniq -c | sort -rn | head -5

# Search for potential attack indicators
grep -iE "(union|select|insert|drop)" access.log | wc -l
grep -iE "(<script|javascript:|onerror=)" access.log | wc -l
grep -E "(\.\./|\.%2[Ff])" access.log | wc -l

# Count HTTP methods
awk '{print $6}' access.log | tr -d '"' | sort | uniq -c | sort -rn

# Calculate total response data
awk '{sum += $10} END {print sum/1024/1024 " MB"}' access.log

**Key Findings**

- Total requests: 10,000
- Unique client IPs: 1,753
- Most active IP shown: 66.249.73.135 (482 requests)
- HTTP 200: 9,126 | HTTP 304: 445
- HTTP 404: 213 | HTTP 301: 164
- Nikto matches: 0
- SQL-related keyword matches: 5
- HTTP methods: 9,952 GET, 42 HEAD, 5 POST, 1 OPTIONS
- Total response data: 2,620.01 MB
  
**Output Files**

*The analysis can generate:*
- unique_ips.txt --- unique client IP addresses
- suspicious_ips.txt --- IPs matching selected indicators
- urls.txt --- unique requested URLs
Verify generated files before using or publishing them. Keyword matches
are not proof of an attack and require further investigation.

**Repository Structure**

apache-log-analysis/

├── README.md

├── access.log

├── unique_ips.txt

├── suspicious_ips.txt

└── urls.txt

**Conclusion**

This lab demonstrates how Linux CLI tools can summarize Apache web
traffic, inspect HTTP responses, identify active clients, and search
logs for potential attack indicators.

**Course Title:** Threat Modelling and Security Monitoring Sessional 

**Course Code:** SEC 204

**Author: Faria Yasmin Jui(ID: 2404036)**

**Department:** Cyber Security Engineering **(CySE)**

**Institution:** University of Frontier Technology, Bangladesh
