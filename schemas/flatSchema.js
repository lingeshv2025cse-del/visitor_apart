const mongoose = require('mongoose');

let flatSchema=mongoose.Schema({

    userId:{
        type:mongoose.Schema.Types.ObjectId,
        ref:"users",
        required:[true,"userid is required"]
    },

    flatNumber:{
        type:String,
        required:[true,"Flat number is mandatory"],
        unique:true
    },

    block:{
        type:String,
        required:[true,"Block is mandatory"]
    },

    floor:{
        type:Number,
        required:[true,"Floor is mandatory"]
    },

    status:{
        type:String,
        enum:["Occupied","Vacant"],
        default:"Occupied"
    }

},{timestamps:true})

let flatModel=mongoose.model("flats",flatSchema)

module.exports=flatModel;