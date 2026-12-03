"""Packaging contract of the detector's Lambda container image."""
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

DETECTOR = Path(__file__).resolve().parent / "SqlIncidentDetector"


class DetectorImageTests(unittest.TestCase):
    def test_publish_output_carries_the_runtime_configuration(self):
        # The Lambda .NET runtime refuses /var/task without <assembly>.runtimeconfig.json; a class library
        # project publishes one only when asked.
        project = ET.parse(DETECTOR / "SqlIncidentDetector.csproj").getroot()
        values = [node.text for node in project.iter("GenerateRuntimeConfigurationFiles")]
        self.assertEqual(["true"], values)
        dockerfile = (DETECTOR / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("RUN dotnet publish --no-restore -c Release -o /out", dockerfile)
        self.assertIn("COPY --from=build /out/ ${LAMBDA_TASK_ROOT}/", dockerfile)


if __name__ == "__main__":
    unittest.main()
