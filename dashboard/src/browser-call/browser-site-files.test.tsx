import { assert, card, item, render } from "./browser-call-fixtures";
import { isLoopbackOrigin } from "./browser-site-line";

// A page sent without encryption says so; a local dev server or private-network page does not.
{
  const at = (origin: string, address_flags: ("international" | "ip_address" | "local_network")[] = []) =>
    render(
      item(
        "page_open",
        { url: `${origin}/` },
        card({ site: { origin, first_visit_in_task: false, left_granted_site: false, address_flags } }),
      ),
    );
  assert(at("http://shop.example.test").includes("data-browser-plaintext"), "T-BCC-74: a plain http page is flagged as not encrypted");
  assert(!at("https://shop.example.test").includes("data-browser-plaintext"), "T-BCC-75: an https page is not flagged");
  for (const local of [
    "http://localhost:3000",
    "http://app.localhost",
    "http://127.0.0.1:8080",
    "http://[::1]:5173",
    "http://localhost.:3000",
    "http://LOCALHOST:3000",
    "http://app.localhost.:8080",
    "http://0.0.0.0:3000",
    "http://[::]:3000",
    "http://127.1:3000",
    "http://[::ffff:127.0.0.1]:3000",
    "http://[::ffff:127.10.20.30]:3000",
  ]) {
    assert(!at(local).includes("data-browser-plaintext"), `T-BCC-76 ${local}: a page on this computer is not flagged`);
  }
  assert(!at("http://intranet.example.test", ["local_network"]).includes("data-browser-plaintext"), "T-BCC-77: a private-network page is not flagged");
  assert(at("HTTP://shop.example.test").includes("data-browser-plaintext"), "T-BCC-78: the scheme is read without case");
  // A host that only starts or ends like a local name still crosses the network.
  for (const remote of [
    "http://localhost.example.test",
    "http://notlocalhost:3000",
    "http://127.0.0.1.example.test",
    "http://[::ffff:203.0.113.5]:3000",
  ]) {
    assert(!isLoopbackOrigin(remote), `T-BCC-81 ${remote}: a remote host is not read as this computer`);
    assert(at(remote).includes("data-browser-plaintext"), `T-BCC-81 ${remote}: a remote http page is flagged`);
  }
  assert(!isLoopbackOrigin("not a url"), "T-BCC-82: an unreadable origin is not read as this computer");
}

// Browser sign-in stores, saved passwords and shell history count as sign-in files; ordinary files do not.
{
  const sends = (path: string) =>
    render(item("browser_file_upload", { paths: [path] }, card({ verb: "upload" }))).includes("data-browser-file-sensitive");
  for (const path of [
    "/tmp/profile/Default/Cookies",
    "/tmp/profile/Default/Login Data",
    "/tmp/profile/Default/Login Data For Account",
    "/tmp/ff/cookies.sqlite",
    "/tmp/ff/logins.json",
    "/tmp/home/.zsh_history",
    "/tmp/home/.pgpass",
    "/tmp/home/.vault-token",
    "/tmp/home/kubeconfig",
    "/tmp/release.jks",
    "/tmp/home/.password-store/site.gpg",
  ]) {
    assert(sends(path), `T-BCC-79 ${path}: a sign-in store is flagged on upload`);
  }
  for (const path of ["/tmp/out/report.pdf", "/tmp/out/cookies.md", "/tmp/out/history.txt"]) {
    assert(!sends(path), `T-BCC-80 ${path}: an ordinary file is not flagged`);
  }
}
