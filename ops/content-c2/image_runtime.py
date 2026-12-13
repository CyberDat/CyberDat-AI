"""Narrowly reconcile existing C2 FastCGI overrides with the approved image runtime paths."""
import re
ALERT='/var/lib/cyberdat-c2-alerts'
CODEC=['/usr/bin/php','/usr/bin/php8.4','/etc/alternatives/php','/dev/null']
def render(text):
    out=[];route='';total=0;images=0
    for line in text.splitlines(keepends=True):
        if line.lstrip().startswith('location '):route=line
        if 'fastcgi_param PHP_ADMIN_VALUE' in line and '/wp-json/cyberdat-content/v2/' in route:
            match=re.search(r'PHP_ADMIN_VALUE "open_basedir=([^"\n]+)";',line)
            if not match:raise ValueError('Unexpected C2 FastCGI override')
            paths=match[1].split(':');required=[ALERT]
            if '/v2/illustrations/' in route:required+=CODEC;images+=1
            for path in required:
                if path not in paths:paths.append(path)
            line=line[:match.start(1)]+':'.join(paths)+line[match.end(1):];total+=1
        out.append(line)
    if total!=10 or images!=4:raise ValueError('Unexpected C2 location inventory')
    return ''.join(out)
