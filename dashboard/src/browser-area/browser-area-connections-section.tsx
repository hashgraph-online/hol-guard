import { HiMiniExclamationTriangle, HiMiniLink, HiMiniShieldCheck, HiMiniShieldExclamation } from "react-icons/hi2";

import {
  connectionDriverName,
  protectionLabel,
  type BrowserConnectionRow,
  type ProtocolProtectionState,
} from "./browser-area-connections";
import type { BrowserAreaDensity } from "./browser-area-model";
import { Details, Empty, Row, RowList, Section, type TileTone } from "./browser-area-rows";

const VISUAL: Record<ProtocolProtectionState, { icon: typeof HiMiniShieldCheck; tone: TileTone; text: string }> = {
  on: { icon: HiMiniShieldCheck, tone: "safe", text: "text-brand-green-text" },
  off: { icon: HiMiniShieldExclamation, tone: "attention", text: "text-brand-attention-text" },
  not_available: { icon: HiMiniShieldExclamation, tone: "neutral", text: "text-brand-dark/75" },
};

/** The browser drivers AI tools start, and whether Guard also checks what each one sends the browser. */
export function ConnectionsSection(props: {
  connections: BrowserConnectionRow[];
  loadError: string | null;
  density: BrowserAreaDensity;
}) {
  const hasUnreadableSettings = props.connections.some((row) => row.protection === "unknown");
  const connected = props.connections.flatMap((row) =>
    row.protection === "unknown" ? [] : [{ ...row, protection: row.protection }],
  );
  if (props.connections.length === 0 && props.loadError === null) return null;
  return (
    <Section
      id="browser-connections"
      icon={HiMiniLink}
      title="Connected browser drivers"
      summary="Guard checks each tool call. With protocol protection on, it also checks every command the driver sends the browser."
      count={connected.length}
    >
      {props.loadError === null ? (
        <RowList>
          {hasUnreadableSettings && (
            <Empty icon={HiMiniExclamationTriangle}>
              Guard could not read some driver settings. Protocol protection is unknown for those drivers.
            </Empty>
          )}
          {connected.map((row) => {
            const visual = VISUAL[row.protection];
            return (
              <Row key={`${row.driver}:${row.harness}`} icon={visual.icon} tone={visual.tone}>
                <p className="break-words font-medium text-brand-dark">
                  {connectionDriverName(row.driver)} in {row.harnessLabel}
                </p>
                <p className={`mt-1 text-sm font-semibold ${visual.text}`}>{protectionLabel(row.protection, row.otherBrowser)}</p>
                {row.reason === "" ? null : <p className="mt-1 max-w-prose text-sm text-brand-dark/75">{row.reason}</p>}
                <Details
                  density={props.density}
                  advanced={[["Settings file", row.settingsPath ?? "unknown"]]}
                  developer={[["Driver", row.driver]]}
                />
              </Row>
            );
          })}
        </RowList>
      ) : (
        <Empty icon={HiMiniExclamationTriangle}>Guard could not read which drivers are connected. Reload to try again.</Empty>
      )}
    </Section>
  );
}
