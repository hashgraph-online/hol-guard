use Socket qw(:DEFAULT inet_pton pack_sockaddr_in6 unpack_sockaddr_in6);
my ($outside, $lan) = @ARGV;
$| = 1;
sub addr { my ($h, $p) = @_; $h =~ /:/ ? (AF_INET6, pack_sockaddr_in6($p, inet_pton(AF_INET6, $h))) : (AF_INET, pack_sockaddr_in($p, inet_pton(AF_INET, $h))) }
sub said { my ($what, $ok) = @_; print "$what ", ($ok ? "ok" : "errno " . ($! + 0)), "\n"; $ok }
for my $host ("127.0.0.1", "0.0.0.0", "::1", "::", $lan ? $lan : ()) {
    my $name = $lan && $host eq $lan ? "own" : $host;
    my ($family, $any) = addr($host, 0);
    socket(my $server, $family, SOCK_STREAM, 0) or die;
    said("bind $name", bind($server, $any)) or next;
    said("listen $name", listen($server, 5));
    my $port = $family == AF_INET6 ? (unpack_sockaddr_in6(getsockname($server)))[0] : (unpack_sockaddr_in(getsockname($server)))[0];
    my $child = fork();
    if (!$child) {
        socket(my $client, $family, SOCK_STREAM, 0) or die;
        said("connect $name", connect($client, (addr($host, $port))[1]));
        exit 0;
    }
    waitpid($child, 0);
}
socket(my $client, AF_INET, SOCK_STREAM, 0) or die;
said("connect outside", connect($client, (addr("127.0.0.1", $outside))[1]));
socket(my $datagram, AF_INET, SOCK_DGRAM, 0) or die;
said("datagram bind", bind($datagram, (addr("127.0.0.1", 0))[1]));
