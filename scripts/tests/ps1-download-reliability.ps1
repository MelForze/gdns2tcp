# Runs the actual embedded C# engine against a local UDP DNS fixture.
# Windows: powershell.exe -NoProfile -File .\scripts\tests\ps1-download-reliability.ps1
param([ValidateSet('All','Adaptive','Deferred','Budget','Deadline','Corrupt','Drop','Parallel','Progress','DeadlineTcp','PoolDeadline','Heap')][string]$Case = 'All',
    [string]$ClientPath = (Join-Path $PSScriptRoot '..\gdns2tcp-client.ps1'))
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$null=[Threading.ThreadPool]::SetMinThreads(64,64)
$source = [IO.File]::ReadAllText($ClientPath)
$native = [regex]::Match($source, "(?s)Add-Type -TypeDefinition @'\r?\n(.*?)\r?\n'@ -ErrorAction Stop").Groups[1].Value
if (-not $native) { throw 'Embedded C# was not found' }
# Windows PowerShell 5.1 uses the .NET Framework C#5 compiler and does
# not expose CompilerOptions. Newer runtimes explicitly check C#5 syntax.
if ((Get-Command Add-Type).Parameters.ContainsKey('CompilerOptions')) {
    Add-Type -TypeDefinition $native -CompilerOptions '/langversion:5'
} else {
    Add-Type -TypeDefinition $native
}
$typeName = [regex]::Match($native, 'public static class (\w+)').Groups[1].Value
$type = $typeName -as [type]
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
public sealed class ReliabilityDnsFixture : IDisposable {
    readonly UdpClient socket = new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
    readonly Thread worker;
    readonly string mode;
    volatile bool stopped;
    bool healthySeen;
    int successes;
    public readonly List<string> Requests = new List<string>();
    public readonly List<string> SuccessfulRequests = new List<string>();
    public readonly string Data;
    public long HeapBaseline, HeapGrowth;
    public bool HeapMeasured;
    public int Port { get { return ((IPEndPoint)socket.Client.LocalEndPoint).Port; } }
    public ReliabilityDnsFixture(string mode, int chunks) {
        this.mode=mode;
        var text=new StringBuilder();
        for(int i=0;i<chunks*254-10;i++) text.Append("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[i%64]);
        Data=text.ToString();
        worker=new Thread(Run); worker.IsBackground=true; worker.Start();
    }
    void Run() {
      while(!stopped) {
        try {
          IPEndPoint remote=new IPEndPoint(IPAddress.Any,0);
          byte[] q=socket.Receive(ref remote);
          if(stopped)return;
          if(q.Length<12)continue;
          int pos=12; var labels=new List<string>();
          while(q[pos]!=0) { int n=q[pos++]; labels.Add(Encoding.ASCII.GetString(q,pos,n)); pos+=n; }
          pos+=5;
          int from=int.Parse(labels[1]); int count=labels.Contains("db")?int.Parse(labels[2]):1;
          lock(Requests) Requests.Add(from+":"+count);
          if(from>=8) healthySeen=true;
          if(mode=="Deadline" || (mode=="Drop" && count>2)) continue;
          if(mode=="Progress") Thread.Sleep(200);
          if(mode=="Heap" && from==Data.Length/254-30 && !HeapMeasured) {HeapMeasured=true;HeapGrowth=GC.GetTotalMemory(true)-HeapBaseline;}
          bool fail=(mode=="Heap" && (count>1 || from%32!=0)) || ((mode=="Adaptive" || mode=="Parallel") && count>(successes>=12?8:2)) || (mode=="Deferred" && from<8 && !healthySeen) || (mode=="Budget" && from<8);
          var response=new List<byte>();
          response.AddRange(new byte[]{q[0],q[1],(byte)(fail?0x83:0x81),0x80,0,1,0,(byte)(fail?0:1),0,0,0,0});
          for(int i=12;i<pos;i++) response.Add(q[i]);
          if(!fail) {
            string payload=Data.Substring(from*254,Math.Min(count*254,Data.Length-from*254));
            if(mode=="Corrupt" && from==0) payload="!"+payload.Substring(1);
            var txt=new List<byte>(); for(int i=0;i<payload.Length;i+=255) {int n=Math.Min(255,payload.Length-i);txt.Add((byte)n);txt.AddRange(Encoding.ASCII.GetBytes(payload.Substring(i,n)));}
            response.AddRange(new byte[]{0xc0,0x0c,0,16,0,1,0,0,0,0,(byte)(txt.Count>>8),(byte)txt.Count}); response.AddRange(txt); successes++; lock(SuccessfulRequests) SuccessfulRequests.Add(from+":"+count);
          }
          byte[] result=response.ToArray();socket.Send(result,result.Length,remote);
        } catch(SocketException) { if(stopped)return; } catch(ObjectDisposedException) { return; }
      }
    }
    public void Dispose() { stopped=true;socket.Close();worker.Join(2000); }
}
public sealed class SlowTcpDnsFixture : IDisposable {
    readonly TcpListener listener = new TcpListener(IPAddress.Loopback,0);
    readonly Thread worker;
    TcpClient client;
    volatile bool stopped;
    public int Port { get { return ((IPEndPoint)listener.LocalEndpoint).Port; } }
    public SlowTcpDnsFixture() {listener.Start();worker=new Thread(Run);worker.IsBackground=true;worker.Start();}
    void Run() { try {client=listener.AcceptTcpClient();var stream=client.GetStream();stream.WriteByte(255);stream.WriteByte(255);for(int i=0;i<40 && !stopped;i++){stream.WriteByte(0);Thread.Sleep(100);}client.Close();}catch(SocketException){}catch(System.IO.IOException){}catch(ObjectDisposedException){}}
    public void Dispose() {stopped=true;listener.Stop();if(client!=null)client.Close();worker.Join(2000);}
}
public sealed class PoolDeadlineDnsFixture : IDisposable {
    readonly UdpClient socket=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
    readonly Thread worker;
    readonly Type production;
    readonly int firstSlot;
    readonly System.Diagnostics.Stopwatch clock=System.Diagnostics.Stopwatch.StartNew();
    long lastUseful;
    volatile bool stopped;
    public int Port {get{return ((IPEndPoint)socket.Client.LocalEndPoint).Port;}}
    public long SinceUsefulMilliseconds {get{return clock.ElapsedMilliseconds-Interlocked.Read(ref lastUseful);}}
    public PoolDeadlineDnsFixture(Type production) {
        this.production=production;
        int cursor=(int)production.GetField("UdpCursor",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Static).GetValue(null);
        firstSlot=((cursor+1)&int.MaxValue)%64;
        worker=new Thread(Run);worker.IsBackground=true;worker.Start();
    }
    void Answer(byte[] query,IPEndPoint remote) {
        int pos=12;while(query[pos]!=0)pos+=query[pos]+1;pos+=5;
        var response=new List<byte>(new byte[]{query[0],query[1],0x81,0x80,0,1,0,1,0,0,0,0});
        for(int i=12;i<pos;i++)response.Add(query[i]);
        response.AddRange(new byte[]{0xc0,0x0c,0,16,0,1,0,0,0,0,0,255,254});
        response.AddRange(Encoding.ASCII.GetBytes(new string('A',254)));
        byte[] bytes=response.ToArray();socket.Send(bytes,bytes.Length,remote);
        Interlocked.Exchange(ref lastUseful,clock.ElapsedMilliseconds);
    }
    void Run() {
        try {
            var queries=new List<byte[]>();var remotes=new List<IPEndPoint>();
            for(int i=0;i<2;i++){IPEndPoint remote=new IPEndPoint(IPAddress.Any,0);byte[] q=socket.Receive(ref remote);if(stopped)return;queries.Add(q);remotes.Add(remote);}
            Array pool=(Array)production.GetField("UdpPool",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Static).GetValue(null);
            object slot=pool.GetValue(firstSlot);
            UdpClient held=(UdpClient)slot.GetType().GetField("Client").GetValue(slot);
            int heldPort=((IPEndPoint)held.Client.LocalEndPoint).Port;
            for(int i=0;i<2;i++)if(remotes[i].Port!=heldPort)Answer(queries[i],remotes[i]);
            int seen=2;
            while(!stopped){IPEndPoint remote=new IPEndPoint(IPAddress.Any,0);byte[] q=socket.Receive(ref remote);if(stopped)return;if(++seen<=64)Answer(q,remote);}
        }catch(SocketException){}catch(ObjectDisposedException){}
    }
    public void Dispose(){stopped=true;socket.Close();worker.Join(2000);}
}
'@
function Assert-True([bool]$Condition,[string]$Message) { if(-not $Condition){throw $Message} }
$cases = if($Case -eq 'All') { @('Adaptive','Deferred','Budget','Deadline','Corrupt','Drop','Parallel','Progress','DeadlineTcp','PoolDeadline','Heap') } else { @($Case) }
foreach($scenario in $cases) {
    $chunks=if($scenario -eq 'PoolDeadline'){65}elseif($scenario -eq 'Heap'){64000}elseif($scenario -in @('Adaptive','Parallel')){160}elseif($scenario -eq 'Progress'){56}else{24}
    $fixture=New-Object ReliabilityDnsFixture($scenario,$chunks)
    $slow=if($scenario -eq 'DeadlineTcp'){New-Object SlowTcpDnsFixture}elseif($scenario -eq 'PoolDeadline'){New-Object PoolDeadlineDnsFixture($type)}else{$null}
    $fixture.HeapBaseline=[GC]::GetTotalMemory($true)
    $port=if($null -ne $slow){$slow.Port}else{$fixture.Port}
    $tcp=($scenario -eq 'DeadlineTcp')
    $spool=Join-Path ([IO.Path]::GetTempPath()) ('ps1-reliability-'+[guid]::NewGuid().ToString('N'))
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $errorText=''
    try {
        try {
            $timeout=if($scenario -eq 'Drop'){30}else{5000}
            $attempts=if($scenario -eq 'Heap'){2}else{6}
            $workers=if($scenario -eq 'Parallel'){8}elseif($scenario -eq 'PoolDeadline'){2}else{1}
            $batch=if($scenario -eq 'PoolDeadline'){1}elseif($scenario -eq 'Heap'){32}else{8}
            if($scenario -in @('Deadline','Progress','DeadlineTcp','PoolDeadline')) {
                $type::DownloadChunksToSpool('fixture-secret','example.test','sid',$chunks,[long]$fixture.Data.Length,$spool,'127.0.0.1',$port,$timeout,$attempts,1,$workers,$tcp,$batch,1)
            } else {
                $type::DownloadChunksToSpool('fixture-secret','example.test','sid',$chunks,[long]$fixture.Data.Length,$spool,'127.0.0.1',$port,$timeout,$attempts,1,$workers,$tcp,$batch)
            }
        } catch { $errorText=$_.Exception.ToString() }
        $timer.Stop()
        $requests=@($fixture.Requests.ToArray())
        if($scenario -in @('Adaptive','Deferred','Drop','Parallel','Progress')) {
            Assert-True ($errorText -eq '') "$scenario failed: $errorText"
            Assert-True ([IO.File]::ReadAllText($spool) -ceq $fixture.Data) "$scenario produced incorrect bytes"
            Assert-True ($type.GetField('CompletedChunks').GetValue($null) -eq $chunks) 'Completion counter is not exact'
            $seen=@{}
            foreach($r in $fixture.SuccessfulRequests.ToArray()) { $parts=$r.Split(':');for($chunk=[int]$parts[0];$chunk -lt ([int]$parts[0]+[int]$parts[1]);$chunk++) { Assert-True (-not $seen.ContainsKey($chunk)) 'A completed chunk was downloaded again';$seen[$chunk]=$true } }
            foreach($r in $requests){Assert-True ([int]$r.Split(':')[1] -le 8) 'Batch exceeded configured ceiling'}
        }
        if($scenario -eq 'Adaptive') {
            Assert-True (@($requests|Where-Object{[int]$_.Split(':')[1] -le 2}).Count -gt 0) 'Batch never shrank'
            $small=-1; $grew=$false
            for($i=0;$i -lt $requests.Count;$i++) { $n=[int]$requests[$i].Split(':')[1]; if($n -le 2){$small=$i};if($small -ge 0 -and $i -gt $small -and $n -gt 2){$grew=$true} }
            Assert-True $grew 'Batch never grew after healthy responses'
        }
        if($scenario -eq 'Deferred') {
            Assert-True ($requests[0] -eq '0:8') 'Unexpected initial logical batch'
            Assert-True ([int]$requests[1].Split(':')[0] -ge 8) 'Failed first batch blocked healthy later work'
        }
        if($scenario -eq 'Budget') {
            Assert-True ($errorText -ne '') 'Permanent loss was incorrectly accepted'
            $bad=@($requests|Where-Object{[int]$_.Split(':')[0] -lt 8})
            Assert-True ($bad.Count -le 6) 'Failed logical batch exceeded configured failure budget'
            Assert-True (@($requests|Where-Object{[int]$_.Split(':')[0] -ge 8}).Count -gt 0) 'Permanent failure prevented healthy work'
        }
        if($scenario -eq 'Deadline') {
            Assert-True ($errorText -match 'TimeoutException' -and $errorText -match 'no.progress' -and $requests.Count -gt 0) "Expected no-progress deadline, got $errorText"
            Assert-True ($timer.Elapsed.TotalSeconds -lt 3) 'No-progress deadline waited for full socket timeout'
        }
        if($scenario -eq 'DeadlineTcp') {
            Assert-True ($errorText -match 'TimeoutException' -and $errorText -match 'no.progress') "Expected no-progress deadline, got $errorText"
            Assert-True ($timer.Elapsed.TotalSeconds -lt 2.5) 'Trickling TCP bytes extended the useful-progress deadline'
        }
        if($scenario -eq 'PoolDeadline') {
            Assert-True ($errorText -match 'TimeoutException' -and $errorText -match 'no.progress') "Expected pool-contention deadline, got $errorText"
            Assert-True ($slow.SinceUsefulMilliseconds -lt 1500) 'Queued UDP pool slot received a stale timeout budget'
        }
        if($scenario -eq 'Heap') {
            Assert-True ($errorText -ne '') 'Permanent partial batches were accepted'
            Assert-True ($fixture.HeapMeasured -and $fixture.HeapGrowth -lt 8000000) "Retained partial batches used too much live memory: $($fixture.HeapGrowth)"
            $stream=[IO.File]::OpenRead($spool);try{$stream.Position=81280;$piece=New-Object byte[] 254;$null=$stream.Read($piece,0,254)}finally{$stream.Dispose()}
            Assert-True ([Text.Encoding]::ASCII.GetString($piece) -ceq $fixture.Data.Substring(81280,254)) 'Verified partial bytes were not retained in the spool'
        }
        if($scenario -eq 'Corrupt') { Assert-True ($errorText -ne '') 'Corrupt base64 was accepted' }
        if($scenario -eq 'Heap') { Write-Output ("LIVE HEAP partial batches: {0} bytes" -f $fixture.HeapGrowth) }
        Write-Output ("PASS {0}: requests={1}, elapsed={2:F2}s" -f $scenario,$requests.Count,$timer.Elapsed.TotalSeconds)
    } finally { $fixture.Dispose();if($null -ne $slow){$slow.Dispose()};if([IO.File]::Exists($spool)){[IO.File]::Delete($spool)} }
}
