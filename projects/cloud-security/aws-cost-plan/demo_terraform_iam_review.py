"""Run the complete temporary pinned-plan review without AWS or Terraform."""

import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent/'src'))
from aws_cost_plan.terraform_iam_review import exercise

if __name__=='__main__':
    with patch('socket.socket',side_effect=AssertionError('network forbidden')):
        result=exercise()
    print(json.dumps(result,sort_keys=True))
