const {execFileSync}=require('node:child_process');const path=require('node:path');process.stdout.write(execFileSync('php',[path.join(__dirname,'research-official-reserve.php')],{encoding:'utf8'}));
