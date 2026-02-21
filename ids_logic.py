ip_counter = {}

def detect_suspicious(ip):
    if ip not in ip_counter:
        ip_counter[ip] = 1
    else:
        ip_counter[ip] += 1

    if ip_counter[ip] > 5:
        return True
    return False