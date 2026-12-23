import { HiMiniQuestionMarkCircle } from "react-icons/hi2";

import { LoggedActionPanel } from "../logged-action-panel";
import { connectionDriverName } from "./browser-area-connections";
import { Row, RowList, Section } from "./browser-area-rows";
import { unlistedToolsReport, type UnlistedToolRow } from "./browser-area-unlisted";

/** Tools a browser driver added that Guard cannot name yet, with one report to copy. Hidden when there are none. */
export function UnlistedToolsSection(props: { tools: UnlistedToolRow[] }) {
  if (props.tools.length === 0) return null;
  return (
    <Section
      id="browser-unlisted-tools"
      icon={HiMiniQuestionMarkCircle}
      title="Tools Guard does not know yet"
      summary="Guard asks about each of these because it cannot tell what they do. A report helps add them."
      count={props.tools.length}
    >
      <RowList>
        {props.tools.map((row) => (
          <Row key={`${row.driver}:${row.tool}`} icon={HiMiniQuestionMarkCircle} tone="neutral">
            <p className="break-words font-medium text-brand-dark">{row.tool}</p>
            <p className="mt-1 text-sm text-brand-dark/75">
              {connectionDriverName(row.driver)}, asked {row.asks} {row.asks === 1 ? "time" : "times"}
            </p>
          </Row>
        ))}
      </RowList>
      <div className="mt-4">
        <LoggedActionPanel
          label="Anonymized report"
          text={unlistedToolsReport(props.tools)}
          copyAriaLabel="Copy the anonymized report to clipboard"
          expandAriaLabel="Expand the anonymized report"
          collapseAriaLabel="Collapse the anonymized report"
        />
        <p className="mt-2 max-w-prose text-sm text-brand-dark/75">
          It holds driver names, tool names and counts only: no sites and nothing you typed. Guard sends nothing. Copy it into a public issue if you want to.
        </p>
      </div>
    </Section>
  );
}
