"use client";

import { useEffect, useMemo } from "react";
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  MarkerType,
  useNodesState,
  useEdgesState,
  type Node,
  type Edge,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

type GraphNode = {
  id: string;
  label: string;
  node_type: string;
  severity: string | null;
};

type GraphEdge = {
  source: string;
  target: string;
  relationship: string;
};

type Props = {
  nodes: GraphNode[];
  edges: GraphEdge[];
};

const colors: Record<string, string> = {
  host: "#2563eb",
  service: "#0891b2",
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#d97706",
  low: "#16a34a",
  informational: "#64748b",
};

export default function AttackGraphView({ nodes, edges }: Props) {
  const initialNodes = useMemo<Node[]>(() => {
    const hosts = nodes.filter((n) => n.node_type === "host");
    const services = nodes.filter((n) => n.node_type === "service");
    const vulnerabilities = nodes.filter(
      (n) => n.node_type === "vulnerability"
    );

    const columns = [hosts, services, vulnerabilities];

    return columns.flatMap((column, columnIndex) =>
      column.map((node, rowIndex) => ({
        id: node.id,
        position: {
          x: columnIndex * 320,
          y: rowIndex * 130,
        },
        data: { label: node.label },
        style: {
          background:
            colors[node.severity || node.node_type] || "#334155",
          color: "#ffffff",
          border: "1px solid #64748b",
          borderRadius: "10px",
          padding: "12px",
          width: 220,
          fontSize: "12px",
        },
      }))
    );
  }, [nodes]);

  const initialEdges = useMemo<Edge[]>(
    () =>
      edges.map((edge, index) => ({
        id: `edge-${index}`,
        source: edge.source,
        target: edge.target,
        label: edge.relationship,
        animated: false,
        style: { stroke: "#94a3b8", strokeWidth: 2 },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: "#94a3b8",
        },
      })),
    [edges]
  );

  const [flowNodes, setFlowNodes, onNodesChange] = useNodesState(initialNodes);
  const [flowEdges, setFlowEdges, onEdgesChange] = useEdgesState(initialEdges);

  useEffect(() => {
    setFlowNodes(initialNodes);
    setFlowEdges(initialEdges);
  }, [initialNodes, initialEdges, setFlowNodes, setFlowEdges]);

  return (
    <div className="h-[550px] w-full overflow-hidden rounded-xl border border-slate-800 bg-slate-950">
      <ReactFlow
        nodes={flowNodes}
        edges={flowEdges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        fitView
      >
        <Background />
        <Controls />
        <MiniMap />
      </ReactFlow>
    </div>
  );
}
