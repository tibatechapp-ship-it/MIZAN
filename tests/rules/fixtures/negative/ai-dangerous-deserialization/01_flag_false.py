from langchain_community.load import load

chain = load(path, allow_dangerous_deserialization=False)
