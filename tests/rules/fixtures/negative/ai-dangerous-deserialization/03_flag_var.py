from langchain_community.load import load

flag = config.get("allow_dangerous")
chain = load(path, allow_dangerous_deserialization=flag)
