import { createRoot } from "react-dom/client";
import { NetworkSwarm } from "../src/network-swarm";

const root = createRoot(document.getElementById("root")!);
function render(prefix: string) {
  root.render(<>
    <button onClick={() => render("pair-two")}>Rotate</button>
    <NetworkSwarm networkName="Team" loading={false} unavailable={false} agents={[{
      network_id: "team", agent_id: "record", display_name: "River", provider: "api",
      registered_at: "2026-01-01T00:00:00Z", last_seen_at: "2026-01-01T00:00:00Z",
      fingerprint_prefix: prefix, state: "paired", capability_state: "verified",
    }]} />
  </>);
}
render("pair-one");
