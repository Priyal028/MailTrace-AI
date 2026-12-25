import ReactFlow, {
  Background,
  Controls
} from "reactflow";

import "reactflow/dist/style.css";

function CampaignGraph({ result }) {

  const nodes = [
    {
      id: "email",
      position: { x: 50, y: 100 },
      data: { label: "Suspicious Email" }
    }
  ];

  const edges = [];

  let nodeNumber = 1;

  result.iocs.domains.forEach((domain) => {

    const id = `domain-${nodeNumber}`;

    nodes.push({
      id: id,
      position: { x: 300, y: nodeNumber * 80 },
      data: { label: domain }
    });

    edges.push({
      id: `email-${id}`,
      source: "email",
      target: id,
      label: "URL domain"
    });

    nodeNumber++;
  });

  result.headers.ips.forEach((ip) => {

    const id = `ip-${nodeNumber}`;

    nodes.push({
      id: id,
      position: { x: 550, y: nodeNumber * 80 },
      data: { label: ip }
    });

    edges.push({
      id: `email-${id}`,
      source: "email",
      target: id,
      label: "relay"
    });

    nodeNumber++;
  });

  return (
    <div style={{ height: "400px" }}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        fitView
      >
        <Background />
        <Controls />
      </ReactFlow>
    </div>
  );
}

export default CampaignGraph;