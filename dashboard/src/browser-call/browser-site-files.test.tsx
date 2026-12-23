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

// BPN-T064: Core lists an upload's files with their sizes and marks the strict ones.
{
  const markup = render(
    item(
      "browser_file_upload",
      { paths: ["reports/summary.pdf", ".env", "/tmp/elsewhere/notes.txt"] },
      card({
        verb: "upload",
        detail: {
          element_preview: null,
          input_kind: null,
          input_length: null,
          input_masked: false,
          files: [
            { name: "reports/summary.pdf", size: 2048 },
            { name: ".env", size: 3, strict: "secret_shaped" },
            { name: "/tmp/elsewhere/notes.txt", size: 5, strict: "outside_workspace" },
          ],
          more_files: 2,
          more_strict_files: 1,
        },
      }),
    ),
  );
  assert(markup.includes("summary.pdf") && markup.includes("2.0 KB"), "T-BCC-83: a listed file shows its size");
  assert(markup.includes("data-browser-file-sensitive"), "T-BCC-84: a secret-shaped file is flagged");
  assert(markup.includes("data-browser-file-outside"), "T-BCC-85: a file outside the workspace is flagged");
  assert(markup.includes("and 2 more files") && markup.includes("One of them is a key or sign-in file, or outside the workspace"), "T-BCC-86: strict files past the list are counted");
}

// Guard's strict count past the list also covers files outside the workspace, so it alone never
// leads the card with the key-file warning.
{
  const markup = render(
    item(
      "browser_file_upload",
      { paths: ["reports/summary.pdf"] },
      card({
        verb: "upload",
        detail: {
          element_preview: null,
          input_kind: null,
          input_length: null,
          input_masked: false,
          files: [{ name: "reports/summary.pdf", size: 2048 }],
          more_files: 1,
          more_strict_files: 1,
        },
      }),
    ),
  );
  assert(!markup.includes("Sends what looks like a key or sign-in file"), "T-BCC-87: an outside file past the list is not called a key file");
  assert(markup.includes("One of them is a key or sign-in file, or outside the workspace"), "T-BCC-87: the strict file past the list is still counted");
}

// A workspace file Core left unmarked is not called a key file, whatever its name.
{
  const markup = render(
    item(
      "browser_file_upload",
      { paths: ["certs/server.pem"] },
      card({
        verb: "upload",
        detail: {
          element_preview: null,
          input_kind: null,
          input_length: null,
          input_masked: false,
          files: [{ name: "certs/server.pem", size: 64 }],
        },
      }),
    ),
  );
  assert(!markup.includes("Sends what looks like a key or sign-in file"), "T-BCC-88: Core's marking decides the key-file warning");
  assert(!markup.includes("data-browser-file-sensitive"), "T-BCC-88: an unmarked listed file is not flagged");
}
