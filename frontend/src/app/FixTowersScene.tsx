"use client";

import { Canvas, useFrame } from "@react-three/fiber";
import { useRef } from "react";
import type { Group } from "three";

export type TowerFix = { rank: number; title: string; share: number; findings: number };

type SceneProps = {
  fixes: TowerFix[];
  hovered: number | null;
  onHover: (rank: number | null) => void;
};

function Towers({ fixes, hovered, onHover }: SceneProps) {
  const group = useRef<Group>(null);
  const maxShare = Math.max(...fixes.map((f) => f.share), 0.0001);
  const spacing = 1.0;
  const offset = ((fixes.length - 1) * spacing) / 2;

  useFrame(({ clock }) => {
    if (group.current) {
      group.current.rotation.y = Math.sin(clock.getElapsedTime() * 0.35) * 0.12;
    }
  });

  return (
    <group ref={group}>
      {fixes.map((fix, i) => {
        const height = 0.3 + (3.0 * fix.share) / maxShare;
        const hue = 2 + (i / Math.max(fixes.length - 1, 1)) * 38;
        const active = hovered === fix.rank;
        return (
          <mesh
            key={fix.rank}
            position={[i * spacing - offset, height / 2, 0]}
            onPointerOver={(event) => {
              event.stopPropagation();
              onHover(fix.rank);
            }}
            onPointerOut={() => onHover(null)}
          >
            <boxGeometry args={[0.7, height, 0.7]} />
            <meshStandardMaterial
              color={`hsl(${hue}, 85%, ${active ? 68 : 52}%)`}
              emissive={`hsl(${hue}, 90%, 35%)`}
              emissiveIntensity={active ? 0.9 : 0.25}
              metalness={0.3}
              roughness={0.4}
            />
          </mesh>
        );
      })}
      <mesh rotation={[-Math.PI / 2, 0, 0]} position={[0, -0.01, 0]}>
        <planeGeometry args={[fixes.length * spacing + 4, 5]} />
        <meshStandardMaterial color="#0b1120" metalness={0.6} roughness={0.5} />
      </mesh>
      <gridHelper args={[fixes.length * spacing + 4, fixes.length + 4, "#26344c", "#1a2740"]} position={[0, 0, 0]} />
    </group>
  );
}

export default function FixTowersScene(props: SceneProps) {
  return (
    <Canvas camera={{ position: [0, 4.5, 12], fov: 38 }} dpr={[1, 2]}>
      <color attach="background" args={["#0b1120"]} />
      <ambientLight intensity={0.7} />
      <directionalLight position={[5, 8, 6]} intensity={1.4} />
      <pointLight position={[-6, 3, -4]} intensity={18} color="#6f9cff" />
      <Towers {...props} />
    </Canvas>
  );
}
