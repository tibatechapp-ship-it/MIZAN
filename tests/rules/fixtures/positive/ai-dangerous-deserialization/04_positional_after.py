import langchain

artifact = langchain.load("chain.pkl", allow_dangerous_deserialization=True)
