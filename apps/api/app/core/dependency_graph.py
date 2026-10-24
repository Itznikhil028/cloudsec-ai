import re
import os
import hcl2
from typing import Dict, List, Set, Any

class ResourceNode:
    def __init__(self, resource_type: str, resource_name: str, config: Dict[str, Any], file_path: str = "main.tf"):
        self.type = resource_type.strip('"')
        self.name = resource_name.strip('"')
        self.id = f"{self.type}.{self.name}"
        self.config = config
        self.file_path = file_path
        self.dependencies: Set[str] = set()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "name": self.name,
            "file_path": self.file_path,
            "dependencies": sorted(list(self.dependencies))
        }

class DependencyGraph:
    def __init__(self):
        self.nodes: Dict[str, ResourceNode] = {}
        self.adj_list: Dict[str, List[str]] = {}

    def add_node(self, node: ResourceNode):
        self.nodes[node.id] = node
        if node.id not in self.adj_list:
            self.adj_list[node.id] = []

    def add_edge(self, source_id: str, target_id: str):
        if source_id in self.nodes and target_id in self.nodes:
            self.nodes[source_id].dependencies.add(target_id)
            if target_id not in self.adj_list[source_id]:
                self.adj_list[source_id].append(target_id)

class TerraformGraphBuilder:
    REF_REGEX = re.compile(r"([a-zA-Z0-9_-]+)\.([a-zA-Z0-9_-]+)")

    @classmethod
    def parse_and_build(cls, tf_code: str) -> DependencyGraph:
        return cls.parse_files({"main.tf": tf_code})

    @classmethod
    def parse_directory(cls, dir_path: str) -> DependencyGraph:
        files = {}
        for root, _, filenames in os.walk(dir_path):
            for file in filenames:
                if file.endswith('.tf'):
                    full_path = os.path.join(root, file)
                    rel_path = os.path.relpath(full_path, dir_path)
                    try:
                        with open(full_path, 'r', encoding='utf-8') as f:
                            files[rel_path] = f.read()
                    except Exception:
                        continue
        return cls.parse_files(files)

    @classmethod
    def parse_files(cls, files: Dict[str, str]) -> DependencyGraph:
        graph = DependencyGraph()
        
        # Pass 1: Parse all files and register nodes
        for rel_path, content in files.items():
            try:
                parsed = hcl2.loads(content)
            except Exception:
                continue

            raw_resources = parsed.get("resource", [])
            for item in raw_resources:
                for res_type, instances in item.items():
                    for res_name, config in instances.items():
                        node = ResourceNode(res_type, res_name, config or {}, file_path=rel_path)
                        graph.add_node(node)

        # Pass 2: Detect references across all parsed nodes
        available_ids = list(graph.nodes.keys())
        for source_id, node in graph.nodes.items():
            refs = cls._extract_references(node.config, available_ids)
            for target_id in refs:
                if target_id != source_id:
                    graph.add_edge(source_id, target_id)

        return graph

    @classmethod
    def _extract_references(cls, value: Any, available_ids: List[str]) -> Set[str]:
        found_refs = set()
        if isinstance(value, str):
            clean_str = value.replace('"', '')
            for match in cls.REF_REGEX.finditer(clean_str):
                candidate = f"{match.group(1)}.{match.group(2)}"
                if candidate in available_ids:
                    found_refs.add(candidate)
        elif isinstance(value, dict):
            for v in value.values():
                found_refs.update(cls._extract_references(v, available_ids))
        elif isinstance(value, list):
            for item in value:
                found_refs.update(cls._extract_references(item, available_ids))
        return found_refs

    @classmethod
    def find_attached_security_controls(cls, graph: DependencyGraph, parent_id: str) -> List[str]:
        attached = []
        for node_id, node in graph.nodes.items():
            if parent_id in node.dependencies:
                attached.append(node_id)
        return attached
