from langchain.agents import create_agent
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain.messages import HumanMessage

from globals.consts import *

import sys
import logging
import asyncio
from pprint import pprint
from dotenv import load_dotenv

logging.basicConfig(level=logging.INFO)

async def main() :
    load_dotenv()


    url = "https://xss-game.appspot.com/level1/frame?query=hey"
    if len(sys.argv) > 1 :
        url = sys.argv[1]

    client = MultiServerMCPClient(
        {
            "rexss" : {
                "transport" : "stdio",
                "command" : "../rexss-mcp/mcpserver",
                "args" : []
            }
        }
    )

    total_tools = await client.get_tools()
    prompt = await client.get_prompt(
        "rexss",
        "check_xss_vulnerabilities"
    )

    agent = create_agent(
        model=MODEL_NAME,
        tools=total_tools,
        system_prompt=prompt[0].content
    )

    response = await agent.ainvoke(
        {
            "messages" : [
                HumanMessage(
                    content=f"check if the site has xss vuln : {url}"
                )
            ]
        }
    )

    for msg in response['messages']:
        logging.info("")
        logging.info("")
        pprint(msg)


if __name__ == "__main__" :
    asyncio.run(main())
