import { useState } from "react";
import { HiMiniQuestionMarkCircle } from "react-icons/hi2";

import { LoggedActionPanel } from "../logged-action-panel";
import { connectionDriverName } from "./browser-area-connections";
import { Row, RowList, Section } from "./browser-area-rows";
import { unlistedToolsReport, type UnlistedToolRow } from "./browser-area-unlisted";

/** Local historical alias matches, without implying verified driver provenance. */
export function UnlistedToolsSection(props: { tools: UnlistedToolRow[]; status?: "partial" | "unavailable" }) {
  const sampleKey = JSON.stringify([props.status, props.tools]);
  const [namedSample, setNamedSample] = useState<string | null>(null);
  const includeNames = namedSample === sampleKey;
  if (props.tools.length === 0 && !props.status) return null;
  return (
    <Section
      id="browser-unlisted-tools"
      icon={HiMiniQuestionMarkCircle}
      title="Unlisted tools in recent approvals"
      summary="These stored call identities matched built-in profile aliases. They do not establish which driver or release was connected."
      count={props.tools.length}
    >
      {props.status === "unavailable" && <p role="status">Recent unlisted tool data is unavailable.</p>}
      {props.status === "partial" && <p role="status">Some recent approvals or tool identities could not be included. This is a partial sample.</p>}
      <RowList>
        {props.tools.map((row) => (
          <Row key={`${row.driver}:${row.tool}`} icon={HiMiniQuestionMarkCircle} tone="neutral">
            <p className="break-words font-medium text-brand-dark">{row.tool}</p>
            <p className="mt-1 text-sm text-brand-dark/75">
              Matched {connectionDriverName(row.driver)} profile, {row.asks} approval {row.asks === 1 ? "request" : "requests"}
            </p>
          </Row>
        ))}
      </RowList>
      {props.tools.length > 0 && (
        <div className="mt-4">
          <label className="block text-sm text-brand-dark/75">
            <input type="checkbox" checked={includeNames} onChange={(event) => setNamedSample(event.target.checked ? sampleKey : null)} />{" "}
            Include tool names (may contain private identifiers)
          </label>
          <LoggedActionPanel
            label="Report preview"
            text={unlistedToolsReport(props.tools, includeNames, props.status === "partial")}
            copyAriaLabel="Copy the report preview to clipboard"
            expandAriaLabel="Expand the report preview"
            collapseAriaLabel="Collapse the report preview"
          />
          <p className="mt-2 max-w-prose text-sm text-brand-dark/75">
            Counts cover at most 1,000 recent approval requests. No arguments or sites are included. Tool names can contain private identifiers; review before sharing. Guard sends nothing automatically.
          </p>
        </div>
      )}
    </Section>
  );
}
