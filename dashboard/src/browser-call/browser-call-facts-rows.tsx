import { HiMiniCodeBracket, HiMiniKey, HiMiniPuzzlePiece, HiMiniShieldExclamation } from "react-icons/hi2";
import type { GuardBrowserCallFactsV1 } from "../guard-types";
import { escapeBidi } from "../mcp-call/mcp-input";
import { CardRow, Flag } from "./browser-call-parts";
import { PERMISSIONS, SCRIPT_TOUCHES } from "./browser-call-facts";

function ScriptRow({ facts }: { facts: GuardBrowserCallFactsV1 }) {
  const touches = facts.script_touches;
  if (touches === undefined) return null;
  return (
    <div data-browser-script-touches>
      <CardRow icon={HiMiniCodeBracket} label="This script touches">
        {touches.length === 0 && facts.script_unlisted !== true ? facts.script_partial !== true && (
          <span className="text-brand-dark/80">
            Guard found no cookies, saved data, requests, forms, files or clipboard. A script can hide them, so read it first.
          </span>
        ) : (
          <span className="flex flex-wrap gap-1.5">
            {touches.map((touch) => (
              <Flag key={touch} tone="attention">{SCRIPT_TOUCHES[touch]}</Flag>
            ))}
            {facts.script_unlisted === true && <Flag tone="attention">Something this page can't name</Flag>}
          </span>
        )}
        {facts.script_partial === true && (
          <span className="mt-1 text-brand-dark/80">
            Guard read only part of this script. The rest may do more, so read it first.
          </span>
        )}
      </CardRow>
    </div>
  );
}

function PermissionRow({ facts }: { facts: GuardBrowserCallFactsV1 }) {
  const permissions = facts.permissions ?? [];
  if (permissions.length === 0) return null;
  return (
    <div data-browser-permissions>
      <CardRow icon={HiMiniShieldExclamation} label="Gives pages">
        <span className="flex flex-wrap gap-1.5">
          {permissions.map((permission) => (
            <Flag key={permission} tone={PERMISSIONS[permission].strict ? "danger" : "attention"}>
              {PERMISSIONS[permission].label}
            </Flag>
          ))}
        </span>
      </CardRow>
    </div>
  );
}

function SignInFileRow({ facts }: { facts: GuardBrowserCallFactsV1 }) {
  const saved = facts.sign_in_file;
  if (saved === undefined) return null;
  const sites = saved.sites;
  return (
    <div data-browser-sign-in-file={saved.use}>
      <CardRow icon={HiMiniKey} label="Sign-in file">
        <span className="break-all text-brand-dark">{saved.file === undefined ? "The browser tool picks the file name" : escapeBidi(saved.file.name)}</span>
        <span className="mt-1 text-brand-dark/80">
          {saved.use === "save"
            ? "Anyone with this file is signed in as this browser."
            : "The browser is signed in as whoever saved this file."}
        </span>
        {sites !== undefined && (
          <span className="mt-1 text-brand-dark/80">{sites === 1 ? "Holds data for 1 site" : `Holds data for ${sites} sites`}</span>
        )}
        {saved.file?.strict === "outside_workspace" && (
          <span className="mt-1.5">
            <Flag tone="attention">Outside the workspace</Flag>
          </span>
        )}
      </CardRow>
    </div>
  );
}

function PageToolRow({ facts }: { facts: GuardBrowserCallFactsV1 }) {
  const tool = facts.page_tool;
  if (tool === undefined) return null;
  return (
    <div data-browser-page-tool>
      <CardRow icon={HiMiniPuzzlePiece} label="This page's own tool">
        <span className="break-all text-brand-dark">{tool.name === undefined ? "The call gives no name Guard can show" : escapeBidi(tool.name)}</span>
        <span className="mt-1 text-brand-dark/80">
          The page wrote this tool and its name. If the page calls it read only, that is the page's claim. Guard can't check it.
        </span>
      </CardRow>
    </div>
  );
}

/** What a script, a permission call, a sign-in file or a page's tool names, as Core read it from the call. */
export function BrowserCallFactsRows({ facts }: { facts?: GuardBrowserCallFactsV1 }) {
  if (facts === undefined) return null;
  return (
    <>
      <PageToolRow facts={facts} />
      <SignInFileRow facts={facts} />
      <PermissionRow facts={facts} />
      <ScriptRow facts={facts} />
    </>
  );
}
